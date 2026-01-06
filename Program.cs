using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using SafeVault.Data;
using SafeVault.Services;
using SafeVault.Authorization;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddRazorPages();

// Configure SQLite database
builder.Services.AddDbContext<SafeVaultDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("DefaultConnection") 
        ?? "DataSource=safevault.db"));

// Register security services
builder.Services.AddScoped<IInputSanitizer, InputSanitizer>();
builder.Services.AddScoped<IUserService, UserService>();
builder.Services.AddScoped<IPasswordHasher, Argon2PasswordHasher>();
builder.Services.AddScoped<SafeVault.Services.IAuthenticationService, SafeVault.Services.AuthenticationService>();

// Configure Authentication
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Login";
        options.LogoutPath = "/Logout";
        options.AccessDeniedPath = "/AccessDenied";
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.SlidingExpiration = true;
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
    });

// Configure Authorization
builder.Services.AddAuthorization(options =>
{
    // Define policies
    options.AddPolicy(Policies.RequireAdminRole, policy =>
        policy.RequireRole(Roles.Admin));

    options.AddPolicy(Policies.RequireModeratorRole, policy =>
        policy.RequireRole(Roles.Moderator));

    options.AddPolicy(Policies.RequireUserRole, policy =>
        policy.RequireRole(Roles.User, Roles.Moderator, Roles.Admin));

    options.AddPolicy(Policies.RequireAdminOrModerator, policy =>
        policy.RequireRole(Roles.Admin, Roles.Moderator));
});

// Register authorization handlers
builder.Services.AddScoped<IAuthorizationHandler, AdminRequirementHandler>();
builder.Services.AddScoped<IAuthorizationHandler, ResourceOwnerHandler>();

var app = builder.Build();

// Create database if it doesn't exist
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<SafeVaultDbContext>();
    db.Database.EnsureCreated();
}

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();

app.UseRouting();

// Add authentication and authorization middleware
app.UseAuthentication();
app.UseAuthorization();

app.MapStaticAssets();
app.MapRazorPages()
   .WithStaticAssets();

app.Run();
