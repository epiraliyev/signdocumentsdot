namespace PdfSigningService;

using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/[controller]")]
public class SigningController : ControllerBase
{
    private readonly SigningService _signingService;

    public SigningController()
    {
        _signingService = new SigningService();
    }

    [HttpPost("signbyPIN")]
    [ProducesResponseType(StatusCodes.Status200OK, Type = typeof(FileContentResult))]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status500InternalServerError)]
    public async Task<IActionResult> signbyPIN([FromForm] IFormFile file, [FromForm] string pin)
    {
        if (file == null || file.Length == 0)
        {
            return BadRequest("No file uploaded.");
        }

        if (string.IsNullOrEmpty(pin))
        {
            return BadRequest("PIN is required.");
        }

        try
        {
            await using var fileStream = file.OpenReadStream();
            byte[] signedPdfBytes = _signingService.SignPdfWithPin(fileStream, pin);
            string signedFileName = $"signed_{Path.GetFileName(file.FileName)}";
            return File(signedPdfBytes, "application/pdf", signedFileName);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"An error occurred: {ex}");
            return StatusCode(500, $"An internal error occurred: {ex.Message}");
        }
    }

    [HttpPost("sign")]
    [ProducesResponseType(StatusCodes.Status200OK, Type = typeof(FileContentResult))]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status500InternalServerError)]
    public async Task<IActionResult> Sign([FromForm] IFormFile file)
    {
        if (file == null || file.Length == 0)
        {
            return BadRequest("No file uploaded.");
        }

        try
        {
            // 1. Find the certificate from the smart card.
            var certificate = _signingService.FindSigningCertificate();
            if (certificate == null)
            {
                return BadRequest("A suitable signing certificate could not be found.");
            }

            // IMPORTANT: For this to work, the smart card PIN must match the one Windows expects.
            // The 'pin' variable itself is not used directly to get the key, but confirms user intent.
            // The OS will prompt for the PIN when the private key is accessed inside SignPdfStream.
            Console.WriteLine($"Found certificate: {certificate.SerialNumber}. Proceeding to sign.");

            // 2. Read the uploaded file into a stream.
            await using var fileStream = file.OpenReadStream();
            // 3. Call the service to perform the signing. The PIN prompt happens here.
            byte[] signedPdfBytes = _signingService.SignPdfStream(fileStream, certificate);
            // 4. Return the signed PDF as a downloadable file.
            string signedFileName = $"signed_{Path.GetFileName(file.FileName)}";
            return File(signedPdfBytes, "application/pdf", signedFileName);
        }
        catch (Exception ex)
        {
            // Log the exception details for debugging
            Console.WriteLine($"An error occurred: {ex}");
            return StatusCode(500, $"An internal error occurred: {ex.Message}");
        }
    }
}