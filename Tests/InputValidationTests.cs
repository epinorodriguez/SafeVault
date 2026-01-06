using NUnit.Framework;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class InputValidationTests
    {
        private IInputSanitizer _sanitizer = null!;

        [SetUp]
        public void Setup()
        {
            _sanitizer = new InputSanitizer();
        }

        #region SQL Injection Tests

        [Test]
        public void TestSqlInjection_SimpleQuoteAttack()
        {
            var maliciousInput = "admin' OR '1'='1";
            
            // Should detect SQL injection pattern
            Assert.That(_sanitizer.ContainsSqlInjectionPatterns(maliciousInput), Is.True);
            
            // Should sanitize the username to alphanumeric only
            var sanitized = _sanitizer.SanitizeUsername(maliciousInput);
            Assert.That(sanitized, Does.Match("^[a-zA-Z0-9_-]*$"));
        }

        [Test]
        public void TestSqlInjection_UnionAttack()
        {
            var maliciousInput = "admin' UNION SELECT * FROM Users--";
            
            // Should detect SQL injection
            Assert.That(_sanitizer.ContainsSqlInjectionPatterns(maliciousInput), Is.True);
            
            var sanitized = _sanitizer.SanitizeUsername(maliciousInput);
            // After sanitization, special SQL keywords should be gone (alphanumeric only)
            Assert.That(sanitized, Does.Match("^[a-zA-Z0-9_-]*$"));
        }

        [Test]
        public void TestSqlInjection_CommentAttack()
        {
            var maliciousInputs = new[]
            {
                "admin'--",
                "admin';--",
                "admin'/*",
                "admin'*/"
            };

            foreach (var input in maliciousInputs)
            {
                Assert.That(_sanitizer.ContainsSqlInjectionPatterns(input), Is.True,
                    $"Failed to detect SQL injection in: {input}");
            }
        }

        [Test]
        public void TestSqlInjection_DropTableAttack()
        {
            var maliciousInput = "admin'; DROP TABLE Users; --";
            
            Assert.That(_sanitizer.ContainsSqlInjectionPatterns(maliciousInput), Is.True);
            
            var sanitized = _sanitizer.SanitizeUsername(maliciousInput);
            // After sanitization, only alphanumeric chars remain
            Assert.That(sanitized, Does.Match("^[a-zA-Z0-9_-]*$"));
        }

        [Test]
        public void TestSqlInjection_BatchedStatements()
        {
            var maliciousInput = "admin'; DELETE FROM Users WHERE '1'='1";
            
            Assert.That(_sanitizer.ContainsSqlInjectionPatterns(maliciousInput), Is.True);
            
            var sanitized = _sanitizer.SanitizeUsername(maliciousInput);
            // After sanitization, only safe chars remain
            Assert.That(sanitized, Does.Match("^[a-zA-Z0-9_-]*$"));
        }

        [Test]
        public void TestSqlInjection_StoredProcedureAttack()
        {
            var maliciousInputs = new[]
            {
                "admin'; EXEC xp_cmdshell('dir'); --",
                "admin'; EXEC sp_executesql N'SELECT * FROM Users'; --"
            };

            foreach (var input in maliciousInputs)
            {
                Assert.That(_sanitizer.ContainsSqlInjectionPatterns(input), Is.True,
                    $"Failed to detect stored procedure attack: {input}");
            }
        }

        [Test]
        public void TestSqlInjection_HexEncodedAttack()
        {
            var maliciousInput = "admin' AND 1=CONVERT(int, (SELECT @@version))--";
            
            Assert.That(_sanitizer.ContainsSqlInjectionPatterns(maliciousInput), Is.True);
        }

        #endregion

        #region XSS Tests

        [Test]
        public void TestXss_BasicScriptTag()
        {
            var maliciousInput = "<script>alert('XSS')</script>";
            
            // Should detect XSS pattern
            Assert.That(_sanitizer.ContainsXssPatterns(maliciousInput), Is.True);
            
            // Should sanitize HTML
            var sanitized = _sanitizer.SanitizeHtml(maliciousInput);
            Assert.That(sanitized, Does.Not.Contain("<script"));
            Assert.That(sanitized, Does.Not.Contain("</script>"));
        }

        [Test]
        public void TestXss_EventHandlerAttack()
        {
            var maliciousInputs = new[]
            {
                "<img src=x onerror=alert('XSS')>",
                "<body onload=alert('XSS')>",
                "<div onclick=alert('XSS')>Click me</div>",
                "<svg onload=alert('XSS')>"
            };

            foreach (var input in maliciousInputs)
            {
                Assert.That(_sanitizer.ContainsXssPatterns(input), Is.True,
                    $"Failed to detect XSS in: {input}");
                
                var sanitized = _sanitizer.SanitizeHtml(input);
                Assert.That(sanitized.ToLower(), Does.Not.Contain("onerror"));
                Assert.That(sanitized.ToLower(), Does.Not.Contain("onload"));
                Assert.That(sanitized.ToLower(), Does.Not.Contain("onclick"));
            }
        }

        [Test]
        public void TestXss_JavascriptProtocol()
        {
            var maliciousInput = "<a href='javascript:alert(\"XSS\")'>Click</a>";
            
            Assert.That(_sanitizer.ContainsXssPatterns(maliciousInput), Is.True);
            
            var sanitized = _sanitizer.SanitizeHtml(maliciousInput);
            Assert.That(sanitized.ToLower(), Does.Not.Contain("javascript:"));
        }

        [Test]
        public void TestXss_IframeInjection()
        {
            var maliciousInput = "<iframe src='http://evil.com/steal.html'></iframe>";
            
            Assert.That(_sanitizer.ContainsXssPatterns(maliciousInput), Is.True);
            
            var sanitized = _sanitizer.SanitizeHtml(maliciousInput);
            Assert.That(sanitized, Does.Not.Contain("<iframe"));
        }

        [Test]
        public void TestXss_ObjectEmbedAttack()
        {
            var maliciousInputs = new[]
            {
                "<object data='http://evil.com/malicious.swf'></object>",
                "<embed src='http://evil.com/malicious.swf'>"
            };

            foreach (var input in maliciousInputs)
            {
                Assert.That(_sanitizer.ContainsXssPatterns(input), Is.True,
                    $"Failed to detect XSS in: {input}");
            }
        }

        [Test]
        public void TestXss_EncodedAttack()
        {
            var maliciousInput = "<img src=x onerror=eval(atob('YWxlcnQoJ1hTUycp'))>";
            
            Assert.That(_sanitizer.ContainsXssPatterns(maliciousInput), Is.True);
            
            var sanitized = _sanitizer.SanitizeHtml(maliciousInput);
            Assert.That(sanitized.ToLower(), Does.Not.Contain("eval"));
        }

        #endregion

        #region Valid Input Tests

        [Test]
        public void TestValidUsername_AllowsAlphanumeric()
        {
            var validUsernames = new[]
            {
                "john123",
                "user_name",
                "test-user",
                "Admin",
                "a"
            };

            foreach (var username in validUsernames)
            {
                var sanitized = _sanitizer.SanitizeUsername(username);
                Assert.That(sanitized, Is.Not.Empty, $"Valid username rejected: {username}");
                Assert.That(_sanitizer.ContainsSqlInjectionPatterns(username), Is.False);
                Assert.That(_sanitizer.ContainsXssPatterns(username), Is.False);
            }
        }

        [Test]
        public void TestValidEmail_ProperFormat()
        {
            var validEmails = new[]
            {
                "user@example.com",
                "test.user@domain.co.uk",
                "admin+tag@company.org"
            };

            foreach (var email in validEmails)
            {
                Assert.That(_sanitizer.IsValidEmail(email), Is.True,
                    $"Valid email rejected: {email}");
                
                var sanitized = _sanitizer.SanitizeEmail(email);
                Assert.That(sanitized, Is.Not.Empty);
            }
        }

        [Test]
        public void TestInvalidEmail_RejectsInvalidFormat()
        {
            var invalidEmails = new[]
            {
                "notanemail",
                "@nodomain.com",
                "user@",
                "user space@domain.com",
                "<script>@evil.com"
            };

            foreach (var email in invalidEmails)
            {
                Assert.That(_sanitizer.IsValidEmail(email), Is.False,
                    $"Invalid email accepted: {email}");
            }
        }

        [Test]
        public void TestUsername_EnforcesLengthLimit()
        {
            var longUsername = new string('a', 50);
            var sanitized = _sanitizer.SanitizeUsername(longUsername);
            
            Assert.That(sanitized.Length, Is.LessThanOrEqualTo(20));
        }

        [Test]
        public void TestUsername_RemovesSpecialCharacters()
        {
            var input = "user@#$%name!";
            var sanitized = _sanitizer.SanitizeUsername(input);
            
            Assert.That(sanitized, Is.EqualTo("username"));
        }

        #endregion

        #region Edge Cases

        [Test]
        public void TestEmptyInput_ReturnsEmpty()
        {
            Assert.That(_sanitizer.SanitizeUsername(""), Is.Empty);
            Assert.That(_sanitizer.SanitizeUsername("   "), Is.Empty);
            Assert.That(_sanitizer.SanitizeEmail(""), Is.Empty);
            Assert.That(_sanitizer.SanitizeHtml(""), Is.Empty);
        }

        [Test]
        public void TestNullInput_HandlesGracefully()
        {
            Assert.That(_sanitizer.SanitizeUsername(null!), Is.Empty);
            Assert.That(_sanitizer.SanitizeEmail(null!), Is.Empty);
            Assert.That(_sanitizer.SanitizeHtml(null!), Is.Empty);
        }

        [Test]
        public void TestWhitespace_TrimsCorrectly()
        {
            var input = "  username  ";
            var sanitized = _sanitizer.SanitizeUsername(input);
            
            Assert.That(sanitized, Is.EqualTo("username"));
        }

        #endregion
    }
}
