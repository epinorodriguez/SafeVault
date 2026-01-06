using Microsoft.EntityFrameworkCore;
using SafeVault.Data;

namespace SafeVault.Services
{
    public interface IUserService
    {
        Task<User?> GetUserByIdAsync(int userId);
        Task<User?> GetUserByUsernameAsync(string username);
        Task<User?> GetUserByEmailAsync(string email);
        Task<IEnumerable<User>> SearchUsersAsync(string searchTerm);
        Task<User> CreateUserAsync(string username, string email);
        Task<bool> UpdateUserAsync(int userId, string username, string email);
        Task<bool> DeleteUserAsync(int userId);
    }

    public class UserService : IUserService
    {
        private readonly SafeVaultDbContext _context;
        private readonly IInputSanitizer _sanitizer;

        public UserService(SafeVaultDbContext context, IInputSanitizer sanitizer)
        {
            _context = context;
            _sanitizer = sanitizer;
        }

        // SECURE: Using parameterized query with Entity Framework
        public async Task<User?> GetUserByIdAsync(int userId)
        {
            // EF Core automatically uses parameterized queries
            return await _context.Users
                .Include(u => u.FinancialRecords)
                .FirstOrDefaultAsync(u => u.UserID == userId);
        }

        // SECURE: Using parameterized query with input validation
        public async Task<User?> GetUserByUsernameAsync(string username)
        {
            // Validate and sanitize input
            if (string.IsNullOrWhiteSpace(username))
                return null;

            var sanitized = _sanitizer.SanitizeUsername(username);
            
            if (string.IsNullOrEmpty(sanitized))
                return null;

            // Check for SQL injection patterns
            if (_sanitizer.ContainsSqlInjectionPatterns(username))
                throw new ArgumentException("Invalid username format");

            // Parameterized query via EF Core
            return await _context.Users
                .FirstOrDefaultAsync(u => u.Username == sanitized);
        }

        // SECURE: Using parameterized query with email validation
        public async Task<User?> GetUserByEmailAsync(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
                return null;

            var sanitized = _sanitizer.SanitizeEmail(email);

            if (!_sanitizer.IsValidEmail(sanitized))
                throw new ArgumentException("Invalid email format");

            // Parameterized query via EF Core
            return await _context.Users
                .FirstOrDefaultAsync(u => u.Email == sanitized);
        }

        // SECURE: Search with parameterized query and LIKE operator
        public async Task<IEnumerable<User>> SearchUsersAsync(string searchTerm)
        {
            if (string.IsNullOrWhiteSpace(searchTerm))
                return new List<User>();

            // Sanitize search term
            var sanitized = _sanitizer.SanitizeUsername(searchTerm);

            if (string.IsNullOrEmpty(sanitized))
                return new List<User>();

            // Check for injection attempts
            if (_sanitizer.ContainsSqlInjectionPatterns(searchTerm))
                throw new ArgumentException("Invalid search term");

            // Parameterized query with EF.Functions.Like for safe LIKE operations
            return await _context.Users
                .Where(u => EF.Functions.Like(u.Username, $"%{sanitized}%"))
                .Take(50) // Limit results to prevent DoS
                .ToListAsync();
        }

        // SECURE: Create user with validation
        public async Task<User> CreateUserAsync(string username, string email)
        {
            // Sanitize inputs
            var sanitizedUsername = _sanitizer.SanitizeUsername(username);
            var sanitizedEmail = _sanitizer.SanitizeEmail(email);

            // Validate
            if (string.IsNullOrEmpty(sanitizedUsername))
                throw new ArgumentException("Invalid username");

            if (!_sanitizer.IsValidEmail(sanitizedEmail))
                throw new ArgumentException("Invalid email");

            // Check for SQL injection patterns
            if (_sanitizer.ContainsSqlInjectionPatterns(username) || 
                _sanitizer.ContainsSqlInjectionPatterns(email))
                throw new ArgumentException("Invalid input detected");

            // Check if user already exists
            var existingUser = await _context.Users
                .FirstOrDefaultAsync(u => u.Username == sanitizedUsername || u.Email == sanitizedEmail);

            if (existingUser != null)
                throw new InvalidOperationException("User already exists");

            var user = new User
            {
                Username = sanitizedUsername,
                Email = sanitizedEmail,
                CreatedAt = DateTime.UtcNow
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            return user;
        }

        // SECURE: Update user with validation
        public async Task<bool> UpdateUserAsync(int userId, string username, string email)
        {
            var user = await _context.Users.FindAsync(userId);
            if (user == null)
                return false;

            // Sanitize inputs
            var sanitizedUsername = _sanitizer.SanitizeUsername(username);
            var sanitizedEmail = _sanitizer.SanitizeEmail(email);

            // Validate
            if (string.IsNullOrEmpty(sanitizedUsername) || !_sanitizer.IsValidEmail(sanitizedEmail))
                throw new ArgumentException("Invalid input");

            user.Username = sanitizedUsername;
            user.Email = sanitizedEmail;

            await _context.SaveChangesAsync();
            return true;
        }

        // SECURE: Delete user with parameterized query
        public async Task<bool> DeleteUserAsync(int userId)
        {
            var user = await _context.Users.FindAsync(userId);
            if (user == null)
                return false;

            _context.Users.Remove(user);
            await _context.SaveChangesAsync();
            return true;
        }
    }
}
