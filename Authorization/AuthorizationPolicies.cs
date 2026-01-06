using Microsoft.AspNetCore.Authorization;

namespace SafeVault.Authorization
{
    // Define role constants
    public static class Roles
    {
        public const string Admin = "Admin";
        public const string Moderator = "Moderator";
        public const string User = "User";
    }

    // Define policy names
    public static class Policies
    {
        public const string RequireAdminRole = "RequireAdminRole";
        public const string RequireModeratorRole = "RequireModeratorRole";
        public const string RequireUserRole = "RequireUserRole";
        public const string RequireAdminOrModerator = "RequireAdminOrModerator";
    }

    // Custom authorization requirement for administrative access
    public class AdminRequirement : IAuthorizationRequirement
    {
    }

    // Handler for admin requirement
    public class AdminRequirementHandler : AuthorizationHandler<AdminRequirement>
    {
        protected override Task HandleRequirementAsync(
            AuthorizationHandlerContext context,
            AdminRequirement requirement)
        {
            if (context.User.IsInRole(Roles.Admin))
            {
                context.Succeed(requirement);
            }

            return Task.CompletedTask;
        }
    }

    // Custom authorization requirement for resource ownership
    public class ResourceOwnerRequirement : IAuthorizationRequirement
    {
    }

    // Handler to check if user owns the resource
    public class ResourceOwnerHandler : AuthorizationHandler<ResourceOwnerRequirement>
    {
        protected override Task HandleRequirementAsync(
            AuthorizationHandlerContext context,
            ResourceOwnerRequirement requirement)
        {
            // Check if user is admin (admins can access all resources)
            if (context.User.IsInRole(Roles.Admin))
            {
                context.Succeed(requirement);
                return Task.CompletedTask;
            }

            // Additional logic would go here to check resource ownership
            // This would typically involve checking a resource ID against the user's ID

            return Task.CompletedTask;
        }
    }
}
