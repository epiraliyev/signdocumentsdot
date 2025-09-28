namespace PdfSigningService;

using System.Security.Cryptography;
using iText.Signatures;
using Net.Pkcs11Interop.HighLevelAPI; // The main library namespace
using Net.Pkcs11Interop.Common;

/// <summary>
/// A custom iText IExternalSignature implementation that uses a live, logged-in PKCS#11 session.
/// </summary>
public class Pkcs11Signature : IExternalSignature
{
    private readonly ISession _session;
    private readonly IObjectHandle _privateKeyHandle;
    private readonly string _encryptionAlgorithm;
    private readonly string _hashAlgorithm;

    public Pkcs11Signature(ISession session, IObjectHandle privateKeyHandle, string encryptionAlgorithm)
    {
        _session = session;
        _privateKeyHandle = privateKeyHandle;
        _encryptionAlgorithm = encryptionAlgorithm;
        _hashAlgorithm = "SHA256"; // We are hardcoding SHA256 for this example
    }

    public string GetDigestAlgorithmName()
    {
        // iText expects names like "SHA256", "SHA384", "SHA512"
        return _hashAlgorithm;
    }

    public string GetSignatureAlgorithmName()
    {
        // iText expects "RSA" for RSA PKCS#1 v1.5 and "ECDSA" for ECDSA
        return _encryptionAlgorithm.ToUpperInvariant() switch
        {
            "RSA" => "RSA",
            "ECDSA" => "ECDSA",
            _ => throw new NotSupportedException("Encryption algorithm not supported.")
        };
    }

    public ISignatureMechanismParams GetSignatureMechanismParameters()
    {
        // Return null for standard RSA PKCS#1 v1.5 and ECDSA (no special parameters).
        // If you later switch to RSA-PSS, you must provide PSS parameters here.
        return null;
    }

    public byte[] Sign(byte[] message)
    {
        // Choose PKCS#11 mechanism based on algorithm and hash.
        // For RSA with SHA-256, have the token hash+sign (CKM_SHA256_RSA_PKCS).
        // For ECDSA with SHA-256, use CKM_ECDSA_SHA256 if the token supports it.
        CKM mechanismType = _encryptionAlgorithm.ToUpperInvariant() switch
        {
            "RSA" => CKM.CKM_SHA256_RSA_PKCS,
            "ECDSA" => CKM.CKM_ECDSA_SHA256,
            _ => throw new NotSupportedException("Encryption algorithm not supported.")
        };

        var mechanism = _session.Factories.MechanismFactory.Create(mechanismType);

        // Sign the data using the active session and the private key handle
        return _session.Sign(mechanism, _privateKeyHandle, message);
    }

    public string GetHashAlgorithm() => _hashAlgorithm;
    public string GetEncryptionAlgorithm() => _encryptionAlgorithm;
}