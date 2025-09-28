using System.Security.Cryptography.X509Certificates;
using iText.Commons.Bouncycastle.Cert;

namespace PdfSigningService;

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using iText.Commons.Bouncycastle.Cert;
using iText.Bouncycastle.Cert;
using iText.Bouncycastle.X509;
using iText.Kernel.Pdf;
using iText.Signatures;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;

public class SigningService
{
    /// <summary>
    /// Finds a certificate suitable for digital signing from the user's personal certificate store.
    /// </summary>
    public X509Certificate2? FindSigningCertificate()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        foreach (var cert in store.Certificates)
        {
            if (cert.HasPrivateKey && IsForDigitalSignature(cert))
            {
                return cert;
            }
        }

        return null;
    }

    private bool IsForDigitalSignature(X509Certificate2 cert)
    {
        var keyUsageExtension = cert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        return keyUsageExtension != null && keyUsageExtension.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)
                                         && keyUsageExtension.KeyUsages.HasFlag(X509KeyUsageFlags.NonRepudiation);
    }


    public byte[] SignPdfWithPin(Stream pdfInputStream, string pin)
    {
        var factories = new Pkcs11InteropFactories();
        using var library = factories.Pkcs11LibraryFactory.LoadPkcs11Library(
            factories,
            "D:\\Projects\\signdocumentsdot\\PdfSigningService\\PdfSigningService\\Properties\\opensc-pkcs11.dll",
            AppType.MultiThreaded);


        // Find the first slot with a token present
        var slots = library.GetSlotList(SlotsType.WithTokenPresent);
        var slot = slots[0];
        if (slot == null)
        {
            throw new InvalidOperationException("No smart card reader or token found.");
        }

        ISession? session = null;
        try
        {
            // Open a session and log in with the provided PIN
            session = slot.OpenSession(SessionType.ReadWrite);
            session.Login(CKU.CKU_USER, pin);
            Console.WriteLine("PKCS#11 login successful.");

            // --- Find the Signing Certificate and Private Key ---

            // Define a search template for the certificate
            var certSearchTemplate = new List<IObjectAttribute>()
            {
                session.Factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE),
                session.Factories.ObjectAttributeFactory.Create(CKA.CKA_TOKEN, true)
            };


            X509Certificate2? signingCertificate = null;
            foreach (var certHandle in session.FindAllObjects(certSearchTemplate))
            {
                var certValue = session.GetAttributeValue(certHandle, new List<CKA> { CKA.CKA_VALUE }).First()
                    .GetValueAsByteArray();
                var currentCert = new X509Certificate2(certValue);
                if (IsForDigitalSignature(currentCert))
                {
                    signingCertificate = currentCert;
                    break; // Found it, exit loop
                }
            }

            if (signingCertificate == null)
            {
                throw new InvalidOperationException("No certificate for digital signing was found on the token.");
            }

            Console.WriteLine($"Successfully found signing certificate: {signingCertificate.SerialNumber}");

            // --- Step 2: Find the first available private key for signing ---
            var pkSearchTemplate = new List<IObjectAttribute>
            {
                session.Factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY),
                session.Factories.ObjectAttributeFactory.Create(CKA.CKA_TOKEN, true),
                session.Factories.ObjectAttributeFactory.Create(CKA.CKA_SIGN, true) // Find a key that can be used for signing
            };
            
            IObjectHandle? privateKeyHandle = session.FindAllObjects(pkSearchTemplate).FirstOrDefault();
        
            if (privateKeyHandle == null)
            {
                throw new InvalidOperationException("No private key for signing was found on the token.");
            }
            Console.WriteLine("Successfully found signing private key.");
            

            // --- Perform the PDF Signing ---
            var bcCertificate = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(signingCertificate);
            using var signedPdfStream = new MemoryStream();
            var reader = new PdfReader(pdfInputStream);
            var writer = new PdfWriter(signedPdfStream);
            var signer = new PdfSigner(reader, writer, new StampingProperties().UseAppendMode());

            // We use our custom Pkcs11Signature class which holds the live session
            var externalSignature = new Pkcs11Signature(session, privateKeyHandle, "RSA");
            var itextChain = new IX509Certificate[] { new X509CertificateBC(bcCertificate) };

            signer.SignDetached(new BouncyCastleDigest(), externalSignature, itextChain, null, null, null, 0,
                PdfSigner.CryptoStandard.CMS);

            return signedPdfStream.ToArray();
        }
        finally
        {
            // CRITICAL: Always log out and close the session
            if (session != null)
            {
                session.Logout();
                session.Dispose();
                Console.WriteLine("PKCS#11 session closed.");
            }
        }
    }


    /// <summary>
    /// Signs a PDF provided as a stream and returns the signed PDF as a byte array using Windows PIN prompt.
    /// </summary>
    public byte[] SignPdfStream(Stream pdfInputStream, X509Certificate2 certificate)
    {
        // Get the private key. This is where the PIN prompt will be triggered by the OS.
        AsymmetricAlgorithm? privateKey =
            certificate.GetRSAPrivateKey() ?? (AsymmetricAlgorithm?)certificate.GetECDsaPrivateKey();
        if (privateKey == null)
        {
            throw new InvalidOperationException("Could not get the private key from the certificate.");
        }

        // The signing will be done in memory
        using var signedPdfStream = new MemoryStream();
        var reader = new PdfReader(pdfInputStream);
        var writer = new PdfWriter(signedPdfStream);

        // We leave the output stream open so we can read from it later.
        var signer = new PdfSigner(reader, writer, new StampingProperties().UseAppendMode());

        // Get the certificate chain
        var chain = new X509Chain();
        chain.Build(certificate);
        var certificateChain = chain.ChainElements.Select(e => e.Certificate).ToList();
        IX509Certificate[] itextChain = certificateChain
            .Select(c => new X509CertificateBC(Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(c)))
            .ToArray();

        var externalSignature = new DotNetSignature(privateKey, "SHA256");

        // Perform the signing
        signer.SignDetached(new BouncyCastleDigest(), externalSignature, itextChain, null, null, null, 0,
            PdfSigner.CryptoStandard.CMS);

        // Return the byte array of the signed PDF
        return signedPdfStream.ToArray();
    }
}