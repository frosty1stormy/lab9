using SecurityLib;
using Xunit;
using System.Linq;

namespace SecurityLib.Tests
{
    public class PasswordValidatorTests
    {
        private readonly PasswordValidator _validator = new();

        [Fact]
        public void Empty_ReturnsError()
        {
            var errors = _validator.Validate(string.Empty);
            Assert.Contains(errors, e => e.Code == "EMPTY");
        }

        [Theory]
        [InlineData(" Short1!", "LEN")]
        [InlineData("nouppercase1!", "UPPER")]
        [InlineData("NOLOWERCASE1!", "LOWER")]
        [InlineData("NoDigits!!!", "DIGIT")]
        [InlineData("NoSpecials1234", "SPECIAL")]
        public void MissingRequirements_ReturnsProperCodes(string password, string expectedCode)
        {
            var errors = _validator.Validate(password);
            Assert.Contains(errors, e => e.Code == expectedCode);
        }

        [Theory]
        [InlineData("password")]
        [InlineData("qwerty")]
        [InlineData("123456")]
        [InlineData("admin")]
        public void Banned_CommonPasswords(string password)
        {
            var errors = _validator.Validate(password);
            Assert.Contains(errors, e => e.Code == "BANNED");
        }

        [Fact]
        public void LeadingOrTrailingSpaces_Disallowed()
        {
            var errors = _validator.Validate(" Abcdef1!Abcd ");
            Assert.Contains(errors, e => e.Code == "TRIM");
        }

        [Fact]
        public void RepeatingCharacter4Times_Disallowed()
        {
            var errors = _validator.Validate("AAAAbcdef1!");
            Assert.Contains(errors, e => e.Code == "REPEAT");
        }

        [Fact]
        public void StrongPassword_NoErrors()
        {
            var errors = _validator.Validate("GoodPassw0rd!");
            Assert.Empty(errors);
        }
    }
}