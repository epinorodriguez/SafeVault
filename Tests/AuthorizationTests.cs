using NUnit.Framework;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using System.Security.Claims;
using SafeVault.Authorization;

namespace SafeVault.Tests
{
    [TestFixture]
    public class AuthorizationTests
    {
        #region Role Tests

        [Test]
        public void TestRoles_ConstantsAreDefined()
        {
            Assert.That(Roles.Admin, Is.EqualTo("Admin"));
            Assert.That(Roles.Moderator, Is.EqualTo("Moderator"));
            Assert.That(Roles.User, Is.EqualTo("User"));
        }

        [Test]
        public void TestPolicies_ConstantsAreDefined()
        {
            Assert.That(Policies.RequireAdminRole, Is.EqualTo("RequireAdminRole"));
            Assert.That(Policies.RequireModeratorRole, Is.EqualTo("RequireModeratorRole"));
            Assert.That(Policies.RequireUserRole, Is.EqualTo("RequireUserRole"));
            Assert.That(Policies.RequireAdminOrModerator, Is.EqualTo("RequireAdminOrModerator"));
        }

        #endregion

        #region Admin Requirement Handler Tests

        [Test]
        public async Task TestAdminRequirement_AdminUser_Succeeds()
        {
            var handler = new AdminRequirementHandler();
            var requirement = new AdminRequirement();

            var claims = new[]
            {
                new Claim(ClaimTypes.Name, "admin"),
                new Claim(ClaimTypes.Role, Roles.Admin)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var context = new AuthorizationHandlerContext(
                new[] { requirement },
                user,
                null);

            await handler.HandleAsync(context);

            Assert.That(context.HasSucceeded, Is.True);
        }

        [Test]
        public async Task TestAdminRequirement_RegularUser_Fails()
        {
            var handler = new AdminRequirementHandler();
            var requirement = new AdminRequirement();

            var claims = new[]
            {
                new Claim(ClaimTypes.Name, "user"),
                new Claim(ClaimTypes.Role, Roles.User)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var context = new AuthorizationHandlerContext(
                new[] { requirement },
                user,
                null);

            await handler.HandleAsync(context);

            Assert.That(context.HasSucceeded, Is.False);
        }

        [Test]
        public async Task TestAdminRequirement_ModeratorUser_Fails()
        {
            var handler = new AdminRequirementHandler();
            var requirement = new AdminRequirement();

            var claims = new[]
            {
                new Claim(ClaimTypes.Name, "moderator"),
                new Claim(ClaimTypes.Role, Roles.Moderator)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var context = new AuthorizationHandlerContext(
                new[] { requirement },
                user,
                null);

            await handler.HandleAsync(context);

            Assert.That(context.HasSucceeded, Is.False);
        }

        [Test]
        public async Task TestAdminRequirement_NoRole_Fails()
        {
            var handler = new AdminRequirementHandler();
            var requirement = new AdminRequirement();

            var claims = new[]
            {
                new Claim(ClaimTypes.Name, "user")
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var context = new AuthorizationHandlerContext(
                new[] { requirement },
                user,
                null);

            await handler.HandleAsync(context);

            Assert.That(context.HasSucceeded, Is.False);
        }

        #endregion

        #region Resource Owner Handler Tests

        [Test]
        public async Task TestResourceOwner_AdminUser_Succeeds()
        {
            var handler = new ResourceOwnerHandler();
            var requirement = new ResourceOwnerRequirement();

            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "1"),
                new Claim(ClaimTypes.Name, "admin"),
                new Claim(ClaimTypes.Role, Roles.Admin)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var context = new AuthorizationHandlerContext(
                new[] { requirement },
                user,
                null);

            await handler.HandleAsync(context);

            Assert.That(context.HasSucceeded, Is.True);
        }

        [Test]
        public async Task TestResourceOwner_RegularUser_RequiresOwnership()
        {
            var handler = new ResourceOwnerHandler();
            var requirement = new ResourceOwnerRequirement();

            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "2"),
                new Claim(ClaimTypes.Name, "user"),
                new Claim(ClaimTypes.Role, Roles.User)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var context = new AuthorizationHandlerContext(
                new[] { requirement },
                user,
                null);

            await handler.HandleAsync(context);

            // Without resource context, regular users don't automatically succeed
            Assert.That(context.HasSucceeded, Is.False);
        }

        #endregion

        #region Claims Principal Tests

        [Test]
        public void TestClaimsPrincipal_AdminRole_IsInRole()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "1"),
                new Claim(ClaimTypes.Name, "admin"),
                new Claim(ClaimTypes.Role, Roles.Admin)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            Assert.That(user.IsInRole(Roles.Admin), Is.True);
            Assert.That(user.IsInRole(Roles.User), Is.False);
            Assert.That(user.IsInRole(Roles.Moderator), Is.False);
        }

        [Test]
        public void TestClaimsPrincipal_UserRole_IsInRole()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "2"),
                new Claim(ClaimTypes.Name, "testuser"),
                new Claim(ClaimTypes.Role, Roles.User)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            Assert.That(user.IsInRole(Roles.User), Is.True);
            Assert.That(user.IsInRole(Roles.Admin), Is.False);
            Assert.That(user.IsInRole(Roles.Moderator), Is.False);
        }

        [Test]
        public void TestClaimsPrincipal_ModeratorRole_IsInRole()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "3"),
                new Claim(ClaimTypes.Name, "moderator"),
                new Claim(ClaimTypes.Role, Roles.Moderator)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            Assert.That(user.IsInRole(Roles.Moderator), Is.True);
            Assert.That(user.IsInRole(Roles.Admin), Is.False);
            Assert.That(user.IsInRole(Roles.User), Is.False);
        }

        [Test]
        public void TestClaimsPrincipal_GetUserId()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "123"),
                new Claim(ClaimTypes.Name, "testuser"),
                new Claim(ClaimTypes.Role, Roles.User)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var userIdClaim = user.FindFirst(ClaimTypes.NameIdentifier);
            Assert.That(userIdClaim, Is.Not.Null);
            Assert.That(userIdClaim!.Value, Is.EqualTo("123"));
        }

        [Test]
        public void TestClaimsPrincipal_GetUsername()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "1"),
                new Claim(ClaimTypes.Name, "johndoe"),
                new Claim(ClaimTypes.Role, Roles.User)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            Assert.That(user.Identity!.Name, Is.EqualTo("johndoe"));
        }

        [Test]
        public void TestClaimsPrincipal_MultipleRoles()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "1"),
                new Claim(ClaimTypes.Name, "superuser"),
                new Claim(ClaimTypes.Role, Roles.Admin),
                new Claim(ClaimTypes.Role, Roles.Moderator)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            Assert.That(user.IsInRole(Roles.Admin), Is.True);
            Assert.That(user.IsInRole(Roles.Moderator), Is.True);
        }

        #endregion

        #region Authorization Scenarios

        [Test]
        public void TestAuthorizationScenario_AdminAccessingAdminDashboard_Allowed()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "1"),
                new Claim(ClaimTypes.Name, "admin"),
                new Claim(ClaimTypes.Role, Roles.Admin)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            // Admin should be able to access admin dashboard
            Assert.That(user.IsInRole(Roles.Admin), Is.True);
        }

        [Test]
        public void TestAuthorizationScenario_UserAccessingAdminDashboard_Denied()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "2"),
                new Claim(ClaimTypes.Name, "regularuser"),
                new Claim(ClaimTypes.Role, Roles.User)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            // Regular user should NOT be able to access admin dashboard
            Assert.That(user.IsInRole(Roles.Admin), Is.False);
        }

        [Test]
        public void TestAuthorizationScenario_ModeratorAccessingModeratorTools_Allowed()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "3"),
                new Claim(ClaimTypes.Name, "moderator"),
                new Claim(ClaimTypes.Role, Roles.Moderator)
            };
            var identity = new ClaimsIdentity(claims, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            Assert.That(user.IsInRole(Roles.Moderator), Is.True);
        }

        [Test]
        public void TestAuthorizationScenario_UnauthenticatedUser_NoRoles()
        {
            var identity = new ClaimsIdentity(); // Not authenticated
            var user = new ClaimsPrincipal(identity);

            Assert.That(user.Identity!.IsAuthenticated, Is.False);
            Assert.That(user.IsInRole(Roles.Admin), Is.False);
            Assert.That(user.IsInRole(Roles.User), Is.False);
        }

        #endregion
    }
}
