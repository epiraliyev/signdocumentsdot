using System.Security.Cryptography;
using iText.Signatures;

namespace PdfSigningService;



public class DotNetSignature : IExternalSignature
{
    private readonly AsymmetricAlgorithm _privateKey;
    private readonly string _hashAlgorithm;

    public DotNetSignature(AsymmetricAlgorithm privateKey, string hashAlgorithm)
    {
        _privateKey = privateKey;
        _hashAlgorithm = NormalizeHashName(hashAlgorithm); // e.g., "SHA256"
    }

    private static string NormalizeHashName(string name) =>
        name.Replace("-", "", StringComparison.OrdinalIgnoreCase).ToUpperInvariant();

    public string GetDigestAlgorithmName()
    {
        // iText expects names like "SHA256", "SHA384", "SHA512"
        return _hashAlgorithm;
    }

    public string GetSignatureAlgorithmName()
    {
        // For PKCS#1 v1.5 RSA use "RSA"; for ECDSA use "ECDSA"
        return _privateKey switch
        {
            RSA => "RSA",
            ECDsa => "ECDSA",
            _ => throw new NotSupportedException("Private key algorithm not supported.")
        };
    }

    public ISignatureMechanismParams GetSignatureMechanismParameters()
    {
        // Return null for RSA PKCS#1 v1.5 and standard ECDSA.
        // If you switch to RSA-PSS, you would return PSS parameters here.
        return null;
    }

    public virtual byte[] Sign(byte[] message)
    {
        if (_privateKey is RSA rsa)
        {
            return rsa.SignData(message, new HashAlgorithmName(_hashAlgorithm), RSASignaturePadding.Pkcs1);
        }

        if (_privateKey is ECDsa ecdsa)
        {
            return ecdsa.SignData(message, new HashAlgorithmName(_hashAlgorithm));
        }

        throw new NotSupportedException("Private key algorithm not supported.");
    }

    public virtual string GetHashAlgorithm() => _hashAlgorithm;

    public virtual string GetEncryptionAlgorithm() => _privateKey switch
    {
        RSA => "RSA",
        ECDsa => "ECDSA",
        _ => throw new NotSupportedException("Private key algorithm not supported.")
    };
}