using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.ComponentModel.DataAnnotations;
using SafeVault.Data;
using SafeVault.Services;

namespace SafeVault.Pages
{
    public class SecureUserManagementModel : PageModel
    {
        private readonly IUserService _userService;

        public SecureUserManagementModel(IUserService userService)
        {
            _userService = userService;
        }

        [BindProperty]
        public UserInputModel NewUser { get; set; } = new();

        [BindProperty]
        public string SearchTerm { get; set; } = string.Empty;

        public IEnumerable<User>? SearchResults { get; set; }
        public string? Message { get; set; }
        public bool IsError { get; set; }

        public class UserInputModel
        {
            [Required(ErrorMessage = "Username is required")]
            [StringLength(20, MinimumLength = 3)]
            [RegularExpression(@"^[a-zA-Z0-9_-]+$", ErrorMessage = "Only alphanumeric, underscore and hyphen allowed")]
            public string Username { get; set; } = string.Empty;

            [Required(ErrorMessage = "Email is required")]
            [EmailAddress]
            public string Email { get; set; } = string.Empty;
        }

        public void OnGet()
        {
        }

        public async Task<IActionResult> OnPostCreateUserAsync()
        {
            if (!ModelState.IsValid)
            {
                return Page();
            }

            try
            {
                var user = await _userService.CreateUserAsync(NewUser.Username, NewUser.Email);
                Message = $"✅ User created successfully! ID: {user.UserID}, Username: {user.Username}";
                IsError = false;
                
                // Clear form
                NewUser = new UserInputModel();
            }
            catch (ArgumentException ex)
            {
                Message = $"🛡️ <strong>Attack Detected!</strong> {ex.Message}";
                IsError = true;
            }
            catch (InvalidOperationException ex)
            {
                Message = $"❌ {ex.Message}";
                IsError = true;
            }
            catch (Exception ex)
            {
                Message = $"❌ Error: {ex.Message}";
                IsError = true;
            }

            return Page();
        }

        public async Task<IActionResult> OnPostSearchAsync()
        {
            if (string.IsNullOrWhiteSpace(SearchTerm))
            {
                Message = "Please enter a search term";
                IsError = true;
                return Page();
            }

            try
            {
                SearchResults = await _userService.SearchUsersAsync(SearchTerm);
                
                if (SearchResults != null && SearchResults.Any())
                {
                    Message = $"✅ Found {SearchResults.Count()} user(s)";
                    IsError = false;
                }
                else
                {
                    Message = "No users found";
                    IsError = false;
                }
            }
            catch (ArgumentException ex)
            {
                Message = $"🛡️ <strong>SQL Injection Attempt Blocked!</strong><br/>Pattern detected: {ex.Message}";
                IsError = true;
            }
            catch (Exception ex)
            {
                Message = $"❌ Error: {ex.Message}";
                IsError = true;
            }

            return Page();
        }
    }
}
