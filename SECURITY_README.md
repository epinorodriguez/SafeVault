# SafeVault Security Implementation Guide

## Overview
SafeVault is a secure web application demonstrating best practices for preventing SQL injection and XSS attacks in ASP.NET Core.

## Security Features Implemented

### 1. Input Validation & Sanitization
- **Location**: `Services/InputSanitizer.cs`
- **Features**:
  - Username sanitization (alphanumeric, underscore, hyphen only)
  - Email validation with regex
  - HTML sanitization using HtmlSanitizer library
  - SQL injection pattern detection
  - XSS pattern detection

### 2. Parameterized Queries
- **Location**: `Services/UserService.cs`
- **Features**:
  - Entity Framework Core with parameterized queries
  - All database operations use parameters (prevents SQL injection)
  - Input validation before database access
  - Secure CRUD operations for User management

### 3. Database Security
- **Location**: `Data/SafeVaultDbContext.cs`
- **Features**:
  - SQLite database with Entity Framework Core
  - Unique constraints on username and email
  - Foreign key relationships with cascade delete
  - Proper data types and length constraints

### 4. Web Security
- **XSS Protection**:
  - Html.Encode() for all user inputs displayed on pages
  - HtmlSanitizer for stripping malicious HTML
  - Content Security Policy ready
  
- **CSRF Protection**:
  - ASP.NET Core anti-forgery tokens (automatic in Razor Pages)
  
- **HTTPS Redirection**: Enabled by default

## Testing

### Unit Tests
Located in `Tests/` directory:

1. **InputValidationTests.cs**
   - Tests SQL injection detection
   - Tests XSS pattern detection
   - Tests valid input handling
   - Tests edge cases (null, empty, whitespace)

2. **SqlInjectionTests.cs**
   - Tests SQL injection attacks
   - Tests parameterized query security
   - Tests data integrity
   - Tests concurrent access

### Running Tests
```bash
# Restore packages
dotnet restore

# Run all tests
dotnet test

# Run specific test class
dotnet test --filter "FullyQualifiedName~InputValidationTests"
dotnet test --filter "FullyQualifiedName~SqlInjectionTests"
```

## Demo Pages

### 1. Form Validation (`/FormValidation`)
- Demonstrates input validation
- Shows SQL injection detection
- Shows XSS detection
- Try attack scenarios provided on the page

### 2. Secure User Management (`/SecureUserManagement`)
- Create users with validation
- Search users securely
- SQL injection attempts are blocked and logged
- Shows parameterized queries in action

## Attack Scenarios to Test

### SQL Injection Examples:
```
admin' OR '1'='1
admin'; DROP TABLE Users--
admin' UNION SELECT * FROM Users--
'; DELETE FROM Users WHERE '1'='1
admin' AND SLEEP(5)--
admin'; EXEC xp_cmdshell('dir')--
```

### XSS Examples:
```
<script>alert('XSS')</script>
<img src=x onerror=alert('XSS')>
<iframe src='http://evil.com'></iframe>
javascript:alert('XSS')
<body onload=alert('XSS')>
```

## Security Checklist

✅ Input validation (client and server-side)
✅ Input sanitization
✅ Parameterized queries (SQL injection prevention)
✅ XSS protection (HTML encoding)
✅ CSRF protection (anti-forgery tokens)
✅ HTTPS redirection
✅ Secure headers
✅ Error handling (no sensitive info leakage)
✅ Database constraints
✅ Rate limiting considerations (Take 50 results max)
✅ Comprehensive testing

## Dependencies

- **Microsoft.EntityFrameworkCore.Sqlite**: Database ORM
- **HtmlSanitizer**: XSS prevention
- **NUnit**: Testing framework

## Running the Application

```bash
# Restore packages
dotnet restore

# Run the application
dotnet run

# Navigate to:
# https://localhost:5001/FormValidation
# https://localhost:5001/SecureUserManagement
```

## Security Best Practices Applied

1. **Defense in Depth**: Multiple layers of security
2. **Principle of Least Privilege**: Minimal database permissions
3. **Input Validation**: Never trust user input
4. **Output Encoding**: Encode all user data displayed
5. **Secure by Default**: HTTPS, CSRF protection enabled
6. **Fail Securely**: Errors don't leak sensitive info
7. **Logging**: Security events are logged
8. **Testing**: Comprehensive security tests

## Future Enhancements

- [ ] Rate limiting
- [ ] Account lockout after failed attempts
- [ ] Security headers (CSP, X-Frame-Options, etc.)
- [ ] Input length limits at application level
- [ ] Audit logging
- [ ] Password hashing (for authentication)
- [ ] Two-factor authentication
- [ ] API rate limiting
