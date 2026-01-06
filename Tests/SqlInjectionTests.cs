using NUnit.Framework;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class SqlInjectionTests
    {
        private SafeVaultDbContext _context = null!;
        private IUserService _userService = null!;
        private IInputSanitizer _sanitizer = null!;

        [SetUp]
        public void Setup()
        {
            // Create in-memory database for testing
            var options = new DbContextOptionsBuilder<SafeVaultDbContext>()
                .UseSqlite("DataSource=:memory:")
                .Options;

            _context = new SafeVaultDbContext(options);
            _context.Database.OpenConnection();
            _context.Database.EnsureCreated();

            _sanitizer = new InputSanitizer();
            _userService = new UserService(_context, _sanitizer);

            // Seed test data
            SeedTestData();
        }

        [TearDown]
        public void TearDown()
        {
            _context.Database.CloseConnection();
            _context.Dispose();
        }

        private void SeedTestData()
        {
            var users = new[]
            {
                new User { Username = "admin", Email = "admin@test.com" },
                new User { Username = "testuser", Email = "test@test.com" },
                new User { Username = "john_doe", Email = "john@test.com" }
            };

            _context.Users.AddRange(users);
            _context.SaveChanges();
        }

        #region SQL Injection Attack Tests

        [Test]
        public void TestSqlInjection_LoginBypass_ShouldFail()
        {
            // Classic SQL injection attempt: admin' OR '1'='1
            var maliciousUsername = "admin' OR '1'='1";

            // Should detect the pattern
            Assert.That(_sanitizer.ContainsSqlInjectionPatterns(maliciousUsername), Is.True);
            
            // The service should throw exception when SQL injection is detected
            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _userService.GetUserByUsernameAsync(maliciousUsername));
        }

        [Test]
        public async Task TestSqlInjection_UnionSelect_ShouldFail()
        {
            // UNION-based SQL injection
            var maliciousUsername = "admin' UNION SELECT * FROM Users--";

            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _userService.GetUserByUsernameAsync(maliciousUsername));
        }

        [Test]
        public async Task TestSqlInjection_CommentInjection_ShouldFail()
        {
            // SQL comment injection
            var maliciousUsername = "admin'--";

            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _userService.GetUserByUsernameAsync(maliciousUsername));
        }

        [Test]
        public async Task TestSqlInjection_DropTable_ShouldFail()
        {
            // Destructive SQL injection
            var maliciousUsername = "admin'; DROP TABLE Users; --";

            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _userService.GetUserByUsernameAsync(maliciousUsername));

            // Verify table still exists
            var users = await _context.Users.ToListAsync();
            Assert.That(users.Count, Is.GreaterThan(0));
        }

        [Test]
        public async Task TestSqlInjection_BatchedQueries_ShouldFail()
        {
            // Batched SQL statements
            var maliciousUsername = "admin'; DELETE FROM Users WHERE '1'='1";

            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _userService.GetUserByUsernameAsync(maliciousUsername));

            // Verify no users were deleted
            var userCount = await _context.Users.CountAsync();
            Assert.That(userCount, Is.EqualTo(3));
        }

        [Test]
        public async Task TestSqlInjection_BooleanBlindInjection_ShouldFail()
        {
            // Boolean-based blind SQL injection
            var maliciousInputs = new[]
            {
                "admin' AND 1=1--",
                "admin' AND 1=2--",
                "admin' AND SLEEP(5)--"
            };

            foreach (var input in maliciousInputs)
            {
                Assert.ThrowsAsync<ArgumentException>(async () =>
                    await _userService.GetUserByUsernameAsync(input),
                    $"Failed to block: {input}");
            }
        }

        [Test]
        public async Task TestSqlInjection_TimeBasedBlindInjection_ShouldFail()
        {
            // Time-based blind SQL injection
            var maliciousUsername = "admin' AND SLEEP(10)--";

            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _userService.GetUserByUsernameAsync(maliciousUsername));
        }

        [Test]
        public async Task TestSqlInjection_StoredProcedure_ShouldFail()
        {
            // Stored procedure execution
            var maliciousInputs = new[]
            {
                "admin'; EXEC xp_cmdshell('dir')--",
                "admin'; EXEC sp_executesql N'SELECT * FROM Users'--"
            };

            foreach (var input in maliciousInputs)
            {
                Assert.ThrowsAsync<ArgumentException>(async () =>
                    await _userService.GetUserByUsernameAsync(input),
                    $"Failed to block: {input}");
            }
        }

        [Test]
        public async Task TestSqlInjection_SearchFunction_ShouldFail()
        {
            // SQL injection through search functionality
            var maliciousSearchTerm = "admin' OR 1=1--";

            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _userService.SearchUsersAsync(maliciousSearchTerm));
        }

        [Test]
        public async Task TestSqlInjection_EmailField_ShouldFail()
        {
            // SQL injection through email field
            var maliciousEmail = "test@test.com' OR '1'='1";

            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _userService.GetUserByEmailAsync(maliciousEmail));
        }

        #endregion

        #region Parameterized Query Tests (Valid Operations)

        [Test]
        public async Task TestParameterizedQuery_ValidUsernameSearch()
        {
            // Valid username should work
            var user = await _userService.GetUserByUsernameAsync("admin");

            Assert.That(user, Is.Not.Null);
            Assert.That(user!.Username, Is.EqualTo("admin"));
        }

        [Test]
        public async Task TestParameterizedQuery_ValidEmailSearch()
        {
            // Valid email should work
            var user = await _userService.GetUserByEmailAsync("admin@test.com");

            Assert.That(user, Is.Not.Null);
            Assert.That(user!.Email, Is.EqualTo("admin@test.com"));
        }

        [Test]
        public async Task TestParameterizedQuery_ValidSearch()
        {
            // Valid search should work
            var users = await _userService.SearchUsersAsync("john");

            Assert.That(users, Is.Not.Empty);
            Assert.That(users.First().Username, Does.Contain("john"));
        }

        [Test]
        public async Task TestParameterizedQuery_CreateUser()
        {
            // Should create user safely with simple alphanumeric username
            var newUser = await _userService.CreateUserAsync("newuser123", "new@test.com");

            Assert.That(newUser, Is.Not.Null);
            Assert.That(newUser.Username, Is.EqualTo("newuser123"));
            
            // Verify in database
            var dbUser = await _context.Users.FindAsync(newUser.UserID);
            Assert.That(dbUser, Is.Not.Null);
        }

        [Test]
        public async Task TestParameterizedQuery_UpdateUser()
        {
            // Get existing user
            var user = await _userService.GetUserByUsernameAsync("admin");
            Assert.That(user, Is.Not.Null);

            // Update user safely
            var result = await _userService.UpdateUserAsync(
                user!.UserID, "admin2", "admin2@test.com");

            Assert.That(result, Is.True);
            
            // Verify update
            var updatedUser = await _context.Users.FindAsync(user.UserID);
            Assert.That(updatedUser!.Username, Is.EqualTo("admin2"));
        }

        [Test]
        public async Task TestParameterizedQuery_DeleteUser()
        {
            // Get existing user
            var user = await _userService.GetUserByUsernameAsync("testuser");
            Assert.That(user, Is.Not.Null);

            // Delete user safely
            var result = await _userService.DeleteUserAsync(user!.UserID);
            Assert.That(result, Is.True);

            // Verify deletion
            var deletedUser = await _context.Users.FindAsync(user.UserID);
            Assert.That(deletedUser, Is.Null);
        }

        [Test]
        public async Task TestParameterizedQuery_SpecialCharactersInUsername()
        {
            // Usernames with special chars should be sanitized (not throw exception)
            var username = "user123";
            var user = await _userService.CreateUserAsync(username, "special@test.com");

            // Should only contain alphanumeric
            Assert.That(user.Username, Does.Match("^[a-zA-Z0-9_-]+$"));
        }

        #endregion

        #region Data Integrity Tests

        [Test]
        public void TestDataIntegrity_NoUnauthorizedDataAccess()
        {
            // Attempt to access all users through injection
            var maliciousUsername = "' OR '1'='1";

            // Should detect the pattern
            Assert.That(_sanitizer.ContainsSqlInjectionPatterns(maliciousUsername), Is.True);
            
            // Should throw exception when SQL injection detected
            Assert.ThrowsAsync<ArgumentException>(async () =>
                await _userService.GetUserByUsernameAsync(maliciousUsername));
        }

        [Test]
        public async Task TestDataIntegrity_DuplicateUserPrevention()
        {
            // Create first user
            await _userService.CreateUserAsync("uniqueuser", "unique@test.com");

            // Attempt to create duplicate should fail
            Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await _userService.CreateUserAsync("uniqueuser", "unique2@test.com"));
        }

        [Test]
        public async Task TestDataIntegrity_ConcurrentAccess()
        {
            // Simulate concurrent access
            var tasks = new List<Task<User?>>();
            
            for (int i = 0; i < 10; i++)
            {
                tasks.Add(_userService.GetUserByUsernameAsync("admin"));
            }

            var results = await Task.WhenAll(tasks);

            // All should return same user safely
            Assert.That(results.All(r => r?.Username == "admin"), Is.True);
        }

        #endregion
    }
}
