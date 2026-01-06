using Microsoft.EntityFrameworkCore;
using SafeVault.Data;

namespace SafeVault.Services
{
    public interface IAuthenticationService
    {
        Task<AuthenticationResult> AuthenticateAsync(string username, string password);
        Task<User> RegisterUserAsync(string username, string email, string password, string role = "User");
        Task<bool> ChangePasswordAsync(int userId, string oldPassword, string newPassword);
        Task UnlockUserAsync(int userId);
        Task<bool> IsUserLockedAsync(string username);
    }

    public class AuthenticationResult
    {
        public bool Success { get; set; }
        public string? ErrorMessage { get; set; }
        public User? User { get; set; }
        public bool IsLocked { get; set; }
        public DateTime? LockedUntil { get; set; }
    }

    public class AuthenticationService : IAuthenticationService
    {
        private readonly SafeVaultDbContext _context;
        private readonly IPasswordHasher _passwordHasher;
        private readonly IInputSanitizer _sanitizer;
        
        private const int MaxFailedAttempts = 5;
        private const int LockoutDurationMinutes = 15;

        public AuthenticationService(
            SafeVaultDbContext context,
            IPasswordHasher passwordHasher,
            IInputSanitizer sanitizer)
        {
            _context = context;
            _passwordHasher = passwordHasher;
            _sanitizer = sanitizer;
        }

        public async Task<AuthenticationResult> AuthenticateAsync(string username, string password)
        {
            // Validate inputs
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            {
                return new AuthenticationResult
                {
                    Success = false,
                    ErrorMessage = "Username and password are required"
                };
            }

            // Sanitize username
            var sanitizedUsername = _sanitizer.SanitizeUsername(username);
            if (string.IsNullOrEmpty(sanitizedUsername))
            {
                return new AuthenticationResult
                {
                    Success = false,
                    ErrorMessage = "Invalid username format"
                };
            }

            // Check for SQL injection attempts
            if (_sanitizer.ContainsSqlInjectionPatterns(username))
            {
                return new AuthenticationResult
                {
                    Success = false,
                    ErrorMessage = "Invalid characters detected"
                };
            }

            // Get user from database using parameterized query
            var user = await _context.Users
                .FirstOrDefaultAsync(u => u.Username == sanitizedUsername);

            if (user == null)
            {
                // Don't reveal if user exists or not
                return new AuthenticationResult
                {
                    Success = false,
                    ErrorMessage = "Invalid username or password"
                };
            }

            // Check if user is locked
            if (user.LockedUntil.HasValue && user.LockedUntil.Value > DateTime.UtcNow)
            {
                return new AuthenticationResult
                {
                    Success = false,
                    ErrorMessage = $"Account is locked until {user.LockedUntil.Value.ToLocalTime()}",
                    IsLocked = true,
                    LockedUntil = user.LockedUntil.Value
                };
            }

            // Clear lockout if time has passed
            if (user.LockedUntil.HasValue && user.LockedUntil.Value <= DateTime.UtcNow)
            {
                user.LockedUntil = null;
                user.FailedLoginAttempts = 0;
            }

            // Check if user is active
            if (!user.IsActive)
            {
                return new AuthenticationResult
                {
                    Success = false,
                    ErrorMessage = "Account is inactive"
                };
            }

            // Verify password
            bool passwordValid = _passwordHasher.VerifyPassword(password, user.PasswordHash);

            if (!passwordValid)
            {
                // Increment failed attempts
                user.FailedLoginAttempts++;
                user.LastLoginAttempt = DateTime.UtcNow;

                // Lock account if max attempts reached
                if (user.FailedLoginAttempts >= MaxFailedAttempts)
                {
                    user.LockedUntil = DateTime.UtcNow.AddMinutes(LockoutDurationMinutes);
                    await _context.SaveChangesAsync();

                    return new AuthenticationResult
                    {
                        Success = false,
                        ErrorMessage = $"Account locked due to too many failed attempts. Try again after {LockoutDurationMinutes} minutes.",
                        IsLocked = true,
                        LockedUntil = user.LockedUntil
                    };
                }

                await _context.SaveChangesAsync();

                return new AuthenticationResult
                {
                    Success = false,
                    ErrorMessage = $"Invalid username or password. {MaxFailedAttempts - user.FailedLoginAttempts} attempts remaining."
                };
            }

            // Successful login - reset failed attempts
            user.FailedLoginAttempts = 0;
            user.LastLoginAttempt = null;
            user.LockedUntil = null;
            user.LastLogin = DateTime.UtcNow;
            await _context.SaveChangesAsync();

            return new AuthenticationResult
            {
                Success = true,
                User = user
            };
        }

        public async Task<User> RegisterUserAsync(string username, string email, string password, string role = "User")
        {
            // Validate inputs
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
                throw new ArgumentException("All fields are required");

            // Sanitize inputs
            var sanitizedUsername = _sanitizer.SanitizeUsername(username);
            var sanitizedEmail = _sanitizer.SanitizeEmail(email);

            if (string.IsNullOrEmpty(sanitizedUsername))
                throw new ArgumentException("Invalid username format");

            if (!_sanitizer.IsValidEmail(sanitizedEmail))
                throw new ArgumentException("Invalid email format");

            // Validate password strength
            if (password.Length < 8)
                throw new ArgumentException("Password must be at least 8 characters long");

            if (!password.Any(char.IsUpper))
                throw new ArgumentException("Password must contain at least one uppercase letter");

            if (!password.Any(char.IsLower))
                throw new ArgumentException("Password must contain at least one lowercase letter");

            if (!password.Any(char.IsDigit))
                throw new ArgumentException("Password must contain at least one number");

            // Check if user already exists
            var existingUser = await _context.Users
                .FirstOrDefaultAsync(u => u.Username == sanitizedUsername || u.Email == sanitizedEmail);

            if (existingUser != null)
                throw new InvalidOperationException("User with this username or email already exists");

            // Validate role
            var validRoles = new[] { "User", "Admin", "Moderator" };
            if (!validRoles.Contains(role))
                throw new ArgumentException("Invalid role");

            // Hash password
            var passwordHash = _passwordHasher.HashPassword(password);

            // Create user
            var user = new User
            {
                Username = sanitizedUsername,
                Email = sanitizedEmail,
                PasswordHash = passwordHash,
                Role = role,
                IsActive = true,
                CreatedAt = DateTime.UtcNow
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            return user;
        }

        public async Task<bool> ChangePasswordAsync(int userId, string oldPassword, string newPassword)
        {
            var user = await _context.Users.FindAsync(userId);
            if (user == null)
                return false;

            // Verify old password
            if (!_passwordHasher.VerifyPassword(oldPassword, user.PasswordHash))
                return false;

            // Validate new password
            if (newPassword.Length < 8)
                throw new ArgumentException("Password must be at least 8 characters long");

            // Hash new password
            user.PasswordHash = _passwordHasher.HashPassword(newPassword);
            await _context.SaveChangesAsync();

            return true;
        }

        public async Task UnlockUserAsync(int userId)
        {
            var user = await _context.Users.FindAsync(userId);
            if (user != null)
            {
                user.LockedUntil = null;
                user.FailedLoginAttempts = 0;
                await _context.SaveChangesAsync();
            }
        }

        public async Task<bool> IsUserLockedAsync(string username)
        {
            var user = await _context.Users
                .FirstOrDefaultAsync(u => u.Username == username);

            if (user == null)
                return false;

            return user.LockedUntil.HasValue && user.LockedUntil.Value > DateTime.UtcNow;
        }
    }
}
