using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SafeVault.Authorization;
using SafeVault.Data;
using AuthService = SafeVault.Services.IAuthenticationService;

namespace SafeVault.Pages.Admin
{
    [Authorize(Policy = Policies.RequireAdminRole)]
    public class DashboardModel : PageModel
    {
        private readonly SafeVaultDbContext _context;
        private readonly AuthService _authService;

        public DashboardModel(SafeVaultDbContext context, AuthService authService)
        {
            _context = context;
            _authService = authService;
        }

        public int TotalUsers { get; set; }
        public int ActiveUsers { get; set; }
        public int LockedUsers { get; set; }
        public int AdminUsers { get; set; }
        public List<User> Users { get; set; } = new();

        public async Task OnGetAsync()
        {
            Users = await _context.Users
                .OrderByDescending(u => u.CreatedAt)
                .ToListAsync();

            TotalUsers = Users.Count;
            ActiveUsers = Users.Count(u => u.IsActive);
            LockedUsers = Users.Count(u => u.LockedUntil.HasValue && u.LockedUntil.Value > DateTime.UtcNow);
            AdminUsers = Users.Count(u => u.Role == Roles.Admin);
        }

        public async Task<IActionResult> OnPostUnlockAsync(int userId)
        {
            await _authService.UnlockUserAsync(userId);
            return RedirectToPage();
        }
    }
}
