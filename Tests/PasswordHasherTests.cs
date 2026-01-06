using NUnit.Framework;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class PasswordHasherTests
    {
        private IPasswordHasher _hasher = null!;

        [SetUp]
        public void Setup()
        {
            _hasher = new Argon2PasswordHasher();
        }

        [Test]
        public void TestHashPassword_CreatesValidHash()
        {
            var password = "MySecurePassword123!";
            var hash = _hasher.HashPassword(password);

            Assert.That(hash, Is.Not.Null);
            Assert.That(hash, Is.Not.Empty);
            Assert.That(hash.Length, Is.GreaterThan(40));
        }

        [Test]
        public void TestHashPassword_DifferentHashesForSamePassword()
        {
            var password = "MySecurePassword123!";
            var hash1 = _hasher.HashPassword(password);
            var hash2 = _hasher.HashPassword(password);

            // Hashes should be different due to different salts
            Assert.That(hash1, Is.Not.EqualTo(hash2));
        }

        [Test]
        public void TestVerifyPassword_CorrectPassword_ReturnsTrue()
        {
            var password = "MySecurePassword123!";
            var hash = _hasher.HashPassword(password);

            var result = _hasher.VerifyPassword(password, hash);

            Assert.That(result, Is.True);
        }

        [Test]
        public void TestVerifyPassword_IncorrectPassword_ReturnsFalse()
        {
            var password = "MySecurePassword123!";
            var wrongPassword = "WrongPassword456!";
            var hash = _hasher.HashPassword(password);

            var result = _hasher.VerifyPassword(wrongPassword, hash);

            Assert.That(result, Is.False);
        }

        [Test]
        public void TestVerifyPassword_EmptyPassword_ReturnsFalse()
        {
            var password = "MySecurePassword123!";
            var hash = _hasher.HashPassword(password);

            var result = _hasher.VerifyPassword("", hash);

            Assert.That(result, Is.False);
        }

        [Test]
        public void TestVerifyPassword_NullPassword_ReturnsFalse()
        {
            var password = "MySecurePassword123!";
            var hash = _hasher.HashPassword(password);

            var result = _hasher.VerifyPassword(null!, hash);

            Assert.That(result, Is.False);
        }

        [Test]
        public void TestVerifyPassword_InvalidHash_ReturnsFalse()
        {
            var password = "MySecurePassword123!";
            var invalidHash = "InvalidHashString";

            var result = _hasher.VerifyPassword(password, invalidHash);

            Assert.That(result, Is.False);
        }

        [Test]
        public void TestHashPassword_EmptyPassword_ThrowsException()
        {
            Assert.Throws<ArgumentException>(() => _hasher.HashPassword(""));
        }

        [Test]
        public void TestHashPassword_NullPassword_ThrowsException()
        {
            Assert.Throws<ArgumentException>(() => _hasher.HashPassword(null!));
        }

        [Test]
        public void TestPasswordHashing_TimingAttackResistance()
        {
            // Test that verification time is constant regardless of password
            var password = "MySecurePassword123!";
            var hash = _hasher.HashPassword(password);

            var startTime1 = DateTime.UtcNow;
            _hasher.VerifyPassword("wrong", hash);
            var duration1 = (DateTime.UtcNow - startTime1).TotalMilliseconds;

            var startTime2 = DateTime.UtcNow;
            _hasher.VerifyPassword("completelywrongpassword123", hash);
            var duration2 = (DateTime.UtcNow - startTime2).TotalMilliseconds;

            // Times should be similar (within 50ms)
            Assert.That(Math.Abs(duration1 - duration2), Is.LessThan(50));
        }
    }
}
