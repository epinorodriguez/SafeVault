using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.ComponentModel.DataAnnotations;
using SafeVault.Services;

namespace SafeVault.Pages
{
    public class FormValidationModel : PageModel
    {
        private readonly IInputSanitizer _sanitizer;

        public FormValidationModel(IInputSanitizer sanitizer)
        {
            _sanitizer = sanitizer;
        }

        [BindProperty]
        public InputModel Input { get; set; } = new();

        public bool SubmissionSuccess { get; set; }
        public string? ErrorMessage { get; set; }

        public class InputModel
        {
            [Required(ErrorMessage = "Username is required")]
            [StringLength(20, MinimumLength = 3, ErrorMessage = "Username must be between 3 and 20 characters")]
            [RegularExpression(@"^[a-zA-Z0-9_-]+$", ErrorMessage = "Username can only contain letters, numbers, underscore and hyphen")]
            public string Username { get; set; } = string.Empty;

            [Required(ErrorMessage = "Email is required")]
            [EmailAddress(ErrorMessage = "Invalid email format")]
            public string Email { get; set; } = string.Empty;
        }

        public void OnGet()
        {
            SubmissionSuccess = false;
        }

        public IActionResult OnPost()
        {
            if (!ModelState.IsValid)
            {
                return Page();
            }

            // Additional security checks
            try
            {
                // Check for SQL injection attempts
                if (_sanitizer.ContainsSqlInjectionPatterns(Input.Username) ||
                    _sanitizer.ContainsSqlInjectionPatterns(Input.Email))
                {
                    ErrorMessage = "⚠️ SQL Injection attempt detected and blocked!";
                    ModelState.AddModelError(string.Empty, "Invalid input detected");
                    return Page();
                }

                // Check for XSS attempts
                if (_sanitizer.ContainsXssPatterns(Input.Username) ||
                    _sanitizer.ContainsXssPatterns(Input.Email))
                {
                    ErrorMessage = "⚠️ XSS attack attempt detected and blocked!";
                    ModelState.AddModelError(string.Empty, "Invalid input detected");
                    return Page();
                }

                // Sanitize inputs
                Input.Username = _sanitizer.SanitizeUsername(Input.Username);
                Input.Email = _sanitizer.SanitizeEmail(Input.Email);

                // Validate email format
                if (!_sanitizer.IsValidEmail(Input.Email))
                {
                    ModelState.AddModelError(nameof(Input.Email), "Invalid email format");
                    return Page();
                }

                // Server-side validation passed
                SubmissionSuccess = true;
            }
            catch (Exception ex)
            {
                ErrorMessage = $"Error: {ex.Message}";
                return Page();
            }

            return Page();
        }
    }
}
