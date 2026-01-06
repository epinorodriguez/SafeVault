using NUnit.Framework;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class AuthenticationTests
    {
        private SafeVaultDbContext _context = null!;
        private IAuthenticationService _authService = null!;
        private IPasswordHasher _passwordHasher = null!;
        private IInputSanitizer _sanitizer = null!;

        [SetUp]
        public void Setup()
        {
            var options = new DbContextOptionsBuilder<SafeVaultDbContext>()
                .UseSqlite("DataSource=:memory:")
                .Options;

            _context = new SafeVaultDbContext(options);
            _context.Database.OpenConnection();
            _context.Database.EnsureCreated();

            _passwordHasher = new Argon2PasswordHasher();
            _sanitizer = new InputSanitizer();
            _authService = new AuthenticationService(_context, _passwordHasher, _sanitizer);
        }

        [TearDown]
        public void TearDown()
        {
            _context.Database.CloseConnection();
            _context.Dispose();
        }

        #region Registration Tests

        [Test]
        public async Task TestRegisterUser_ValidData_Success()
        {
            var user = await _authService.RegisterUserAsync(
                "testuser",
                "test@example.com",
                "Password123!");

            Assert.That(user, Is.Not.Null);
            Assert.That(user.Username, Is.EqualTo("testuser"));
            Assert.That(user.Email, Is.EqualTo("test@example.com"));
            Assert.That(user.Role, Is.EqualTo("User"));
            Assert.That(user.IsActive, Is.True);
        }

        [Test]
        public void TestRegisterUser_WeakPassword_ThrowsException()
        {
            // Too short
            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _authService.RegisterUserAsync("user1", "test@example.com", "Pass1!"));

            // No uppercase
            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _authService.RegisterUserAsync("user2", "test@example.com", "password123!"));

            // No lowercase
            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _authService.RegisterUserAsync("user3", "test@example.com", "PASSWORD123!"));

            // No number
            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _authService.RegisterUserAsync("user4", "test@example.com", "Password!"));
        }

        [Test]
        public async Task TestRegisterUser_DuplicateUsername_ThrowsException()
        {
            await _authService.RegisterUserAsync("duplicate", "test1@example.com", "Password123!");

            Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await _authService.RegisterUserAsync("duplicate", "test2@example.com", "Password123!"));
        }

        [Test]
        public async Task TestRegisterUser_DuplicateEmail_ThrowsException()
        {
            await _authService.RegisterUserAsync("user1", "duplicate@example.com", "Password123!");

            Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await _authService.RegisterUserAsync("user2", "duplicate@example.com", "Password123!"));
        }

        [Test]
        public void TestRegisterUser_InvalidEmail_ThrowsException()
        {
            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _authService.RegisterUserAsync("user", "notanemail", "Password123!"));
        }

        [Test]
        public async Task TestRegisterUser_AdminRole_Success()
        {
            var user = await _authService.RegisterUserAsync(
                "admin",
                "admin@example.com",
                "AdminPass123!",
                "Admin");

            Assert.That(user.Role, Is.EqualTo("Admin"));
        }

        [Test]
        public void TestRegisterUser_InvalidRole_ThrowsException()
        {
            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _authService.RegisterUserAsync(
                    "user",
                    "test@example.com",
                    "Password123!",
                    "InvalidRole"));
        }

        #endregion

        #region Authentication Tests

        [Test]
        public async Task TestAuthenticate_ValidCredentials_Success()
        {
            await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");

            var result = await _authService.AuthenticateAsync("testuser", "Password123!");

            Assert.That(result.Success, Is.True);
            Assert.That(result.User, Is.Not.Null);
            Assert.That(result.User!.Username, Is.EqualTo("testuser"));
        }

        [Test]
        public async Task TestAuthenticate_InvalidPassword_Fails()
        {
            await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");

            var result = await _authService.AuthenticateAsync("testuser", "WrongPassword!");

            Assert.That(result.Success, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("Invalid username or password"));
        }

        [Test]
        public async Task TestAuthenticate_NonExistentUser_Fails()
        {
            var result = await _authService.AuthenticateAsync("nonexistent", "Password123!");

            Assert.That(result.Success, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("Invalid username or password"));
        }

        [Test]
        public async Task TestAuthenticate_EmptyCredentials_Fails()
        {
            var result = await _authService.AuthenticateAsync("", "");

            Assert.That(result.Success, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("required"));
        }

        [Test]
        public async Task TestAuthenticate_SqlInjectionAttempt_Fails()
        {
            await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");

            var result = await _authService.AuthenticateAsync("testuser' OR '1'='1", "anything");

            Assert.That(result.Success, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("Invalid characters"));
        }

        #endregion

        #region Account Lockout Tests

        [Test]
        public async Task TestAccountLockout_MultipleFailedAttempts_LocksAccount()
        {
            await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");

            // Attempt 5 failed logins
            for (int i = 0; i < 5; i++)
            {
                await _authService.AuthenticateAsync("testuser", "WrongPassword!");
            }

            var result = await _authService.AuthenticateAsync("testuser", "WrongPassword!");

            Assert.That(result.Success, Is.False);
            Assert.That(result.IsLocked, Is.True);
            Assert.That(result.ErrorMessage, Does.Contain("locked"));
        }

        [Test]
        public async Task TestAccountLockout_CorrectPasswordAfterLockout_StillLocked()
        {
            await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");

            // Lock account with failed attempts
            for (int i = 0; i < 5; i++)
            {
                await _authService.AuthenticateAsync("testuser", "WrongPassword!");
            }

            // Try correct password - should still be locked
            var result = await _authService.AuthenticateAsync("testuser", "Password123!");

            Assert.That(result.Success, Is.False);
            Assert.That(result.IsLocked, Is.True);
        }

        [Test]
        public async Task TestAccountLockout_UnlockUser_Success()
        {
            var user = await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");

            // Lock account
            for (int i = 0; i < 5; i++)
            {
                await _authService.AuthenticateAsync("testuser", "WrongPassword!");
            }

            // Unlock
            await _authService.UnlockUserAsync(user.UserID);

            // Should be able to login now
            var result = await _authService.AuthenticateAsync("testuser", "Password123!");

            Assert.That(result.Success, Is.True);
        }

        [Test]
        public async Task TestAccountLockout_SuccessfulLogin_ResetsFailedAttempts()
        {
            await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");

            // Make 3 failed attempts
            for (int i = 0; i < 3; i++)
            {
                await _authService.AuthenticateAsync("testuser", "WrongPassword!");
            }

            // Successful login
            var result = await _authService.AuthenticateAsync("testuser", "Password123!");
            Assert.That(result.Success, Is.True);

            // Verify failed attempts were reset
            var user = await _context.Users.FirstAsync(u => u.Username == "testuser");
            Assert.That(user.FailedLoginAttempts, Is.EqualTo(0));
        }

        [Test]
        public async Task TestIsUserLocked_LockedUser_ReturnsTrue()
        {
            await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");

            // Lock account
            for (int i = 0; i < 5; i++)
            {
                await _authService.AuthenticateAsync("testuser", "WrongPassword!");
            }

            var isLocked = await _authService.IsUserLockedAsync("testuser");
            Assert.That(isLocked, Is.True);
        }

        #endregion

        #region Password Change Tests

        [Test]
        public async Task TestChangePassword_ValidOldPassword_Success()
        {
            var user = await _authService.RegisterUserAsync("testuser", "test@example.com", "OldPass123!");

            var result = await _authService.ChangePasswordAsync(user.UserID, "OldPass123!", "NewPass456!");

            Assert.That(result, Is.True);

            // Verify new password works
            var authResult = await _authService.AuthenticateAsync("testuser", "NewPass456!");
            Assert.That(authResult.Success, Is.True);
        }

        [Test]
        public async Task TestChangePassword_InvalidOldPassword_Fails()
        {
            var user = await _authService.RegisterUserAsync("testuser", "test@example.com", "OldPass123!");

            var result = await _authService.ChangePasswordAsync(user.UserID, "WrongOldPass!", "NewPass456!");

            Assert.That(result, Is.False);
        }

        [Test]
        public async Task TestChangePassword_WeakNewPassword_ThrowsException()
        {
            var user = await _authService.RegisterUserAsync("testuser", "test@example.com", "OldPass123!");

            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _authService.ChangePasswordAsync(user.UserID, "OldPass123!", "weak"));
        }

        #endregion

        #region Inactive User Tests

        [Test]
        public async Task TestAuthenticate_InactiveUser_Fails()
        {
            var user = await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");
            
            // Deactivate user
            user.IsActive = false;
            await _context.SaveChangesAsync();

            var result = await _authService.AuthenticateAsync("testuser", "Password123!");

            Assert.That(result.Success, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("inactive"));
        }

        #endregion

        #region Last Login Tracking

        [Test]
        public async Task TestAuthenticate_UpdatesLastLogin()
        {
            var user = await _authService.RegisterUserAsync("testuser", "test@example.com", "Password123!");
            
            Assert.That(user.LastLogin, Is.Null);

            var beforeLogin = DateTime.UtcNow;
            await _authService.AuthenticateAsync("testuser", "Password123!");

            var updatedUser = await _context.Users.FirstAsync(u => u.Username == "testuser");
            Assert.That(updatedUser.LastLogin, Is.Not.Null);
            Assert.That(updatedUser.LastLogin!.Value, Is.GreaterThanOrEqualTo(beforeLogin));
        }

        #endregion
    }
}
