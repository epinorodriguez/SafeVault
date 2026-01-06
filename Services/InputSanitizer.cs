using System.Text.RegularExpressions;
using Ganss.Xss;

namespace SafeVault.Services
{
    public interface IInputSanitizer
    {
        string SanitizeUsername(string input);
        string SanitizeEmail(string input);
        string SanitizeHtml(string input);
        bool IsValidEmail(string email);
        bool ContainsSqlInjectionPatterns(string input);
        bool ContainsXssPatterns(string input);
    }

    public class InputSanitizer : IInputSanitizer
    {
        private readonly HtmlSanitizer _htmlSanitizer;
        private static readonly Regex EmailRegex = new(
            @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
            RegexOptions.Compiled);
        
        private static readonly Regex UsernameRegex = new(
            @"^[a-zA-Z0-9_-]+$",
            RegexOptions.Compiled);

        // SQL Injection patterns to detect
        private static readonly string[] SqlInjectionPatterns = {
            "'", "\"", "--", ";", "/*", "*/", "@@", 
            " or ", " and ", " union ", " select ", " insert ",
            " update ", " delete ", " drop ", " create ", " alter ",
            " exec ", " execute ", " sp_", " xp_", 
            "char(", "nchar(", "varchar(", "nvarchar(",
            "cast(", "convert(", "declare", "begin",
            "cursor", "fetch", "kill", "sys.", "table ",
            "from ", "where ", "join ", "having ", "group by",
            "order by", "waitfor", "delay", "sleep("
        };

        // XSS patterns to detect
        private static readonly string[] XssPatterns = {
            "<script", "</script>", "javascript:", "onerror=",
            "onload=", "onclick=", "onmouseover=", "<iframe",
            "<object", "<embed", "<img", "eval(", "alert("
        };

        public InputSanitizer()
        {
            _htmlSanitizer = new HtmlSanitizer();
            // Configure to remove all HTML tags by default
            _htmlSanitizer.AllowedTags.Clear();
            _htmlSanitizer.AllowedAttributes.Clear();
            _htmlSanitizer.AllowedCssProperties.Clear();
            _htmlSanitizer.AllowedSchemes.Clear();
        }

        public string SanitizeUsername(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return string.Empty;

            // Remove any whitespace
            input = input.Trim();

            // Only allow alphanumeric, underscore, and hyphen
            if (!UsernameRegex.IsMatch(input))
            {
                // Remove invalid characters
                input = Regex.Replace(input, @"[^a-zA-Z0-9_-]", "");
            }

            // Limit length
            if (input.Length > 20)
                input = input.Substring(0, 20);

            return input;
        }

        public string SanitizeEmail(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return string.Empty;

            input = input.Trim().ToLowerInvariant();

            // Remove any characters that are not valid in email
            input = Regex.Replace(input, @"[^a-zA-Z0-9._%+-@]", "");

            return input;
        }

        public string SanitizeHtml(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return string.Empty;

            // Use HtmlSanitizer to strip all HTML tags
            return _htmlSanitizer.Sanitize(input);
        }

        public bool IsValidEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
                return false;

            return EmailRegex.IsMatch(email);
        }

        public bool ContainsSqlInjectionPatterns(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return false;

            var lowerInput = " " + input.ToLowerInvariant() + " ";

            return SqlInjectionPatterns.Any(pattern => 
                lowerInput.Contains(pattern.ToLowerInvariant()));
        }

        public bool ContainsXssPatterns(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return false;

            var lowerInput = input.ToLowerInvariant();

            return XssPatterns.Any(pattern => 
                lowerInput.Contains(pattern.ToLowerInvariant()));
        }
    }
}
