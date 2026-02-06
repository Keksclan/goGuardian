# Security Policy

## Supported Versions

We release patches for security vulnerabilities for the following versions:

| Version | Supported          |
| ------- | ------------------ |
| 1.x.x   | :white_check_mark: |

## Reporting a Vulnerability

We take the security of goGuardian seriously. If you believe you have found a security vulnerability, please report it to us as described below.

### How to Report

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them via email to: **security@example.com**

You should receive a response within 48 hours. If for some reason you do not, please follow up via email to ensure we received your original message.

### What to Include

Please include the following information in your report:

- Type of issue (e.g., buffer overflow, SQL injection, cross-site scripting, etc.)
- Full paths of source file(s) related to the manifestation of the issue
- The location of the affected source code (tag/branch/commit or direct URL)
- Any special configuration required to reproduce the issue
- Step-by-step instructions to reproduce the issue
- Proof-of-concept or exploit code (if possible)
- Impact of the issue, including how an attacker might exploit it

### What to Expect

- **Acknowledgment**: We will acknowledge receipt of your vulnerability report within 48 hours.
- **Communication**: We will keep you informed about the progress of fixing the vulnerability.
- **Disclosure**: We will coordinate the public disclosure with you, aiming for a responsible disclosure timeline.
- **Credit**: We will credit you in the security advisory (unless you prefer to remain anonymous).

## Security Best Practices for Users

### Configuration Security

1. **Never commit secrets**: Use environment variables for sensitive configuration:
   ```yaml
   opaque:
     client_secret: ${GOGUARDIAN_OPAQUE_CLIENT_SECRET}
   ```

2. **Use HTTPS URLs**: Always use HTTPS for JWKS and introspection endpoints:
   ```go
   cfg.JWT.JWKSURL = "https://idp.example.com/.well-known/jwks.json"
   cfg.Opaque.IntrospectionURL = "https://idp.example.com/oauth/introspect"
   ```

3. **Restrict algorithms**: Only allow algorithms your IDP actually uses:
   ```go
   cfg.JWT.AllowedAlgs = []string{"RS256"} // Only what you need
   ```

4. **Set reasonable timeouts**: Prevent DoS by configuring timeouts:
   ```go
   cfg.Timeouts.JWKSFetch = 10 * time.Second
   cfg.Timeouts.Introspection = 5 * time.Second
   ```

### Token Security

1. **Validate audiences**: Always configure expected audiences:
   ```go
   cfg.JWT.Audiences = []string{"your-specific-api"}
   ```

2. **Validate issuers**: Always configure expected issuers:
   ```go
   cfg.JWT.Issuer = "https://idp.example.com/"
   ```

3. **Use short cache TTLs**: Balance performance with security:
   ```go
   cfg.Cache.TTL = 5 * time.Minute // Adjust based on your needs
   ```

### Production Checklist

- [ ] Using HTTPS for all external endpoints
- [ ] Secrets stored in environment variables, not in code
- [ ] Appropriate timeout values configured
- [ ] Audience and issuer validation enabled
- [ ] Only necessary algorithms allowed
- [ ] DevMode disabled in production
- [ ] Metrics endpoint protected (if exposed)

## Security Features

goGuardian includes several security features by design:

### Token Protection
- **Tokens are never logged**: Even in DevMode, only truncated previews are shown
- **Cache keys are hashed**: Tokens are stored by SHA-256 hash, not plaintext
- **No token in error messages**: Error responses don't leak token information

### Input Validation
- **Algorithm validation**: Only configured algorithms are accepted
- **Issuer validation**: Tokens from unexpected issuers are rejected
- **Audience validation**: Tokens not intended for your API are rejected
- **Expiration validation**: Expired tokens are always rejected
- **Expiration required**: Tokens without `exp` claim are rejected by default (`RequireExpiresAt: true`)

### DoS Protection
- **Response size limits**: JWKS fetch (1MB) and introspection (64KB) responses are size-limited
- **Token length limit**: Tokens larger than 16KB are rejected to prevent memory exhaustion
- **Configurable timeouts**: All HTTP operations have configurable timeouts

### Cryptographic Security
- **Standard library crypto**: Uses Go's `crypto/*` packages
- **No custom crypto**: All cryptographic operations use battle-tested implementations
- **Secure key handling**: Private keys are never required; only public keys from JWKS
- **Minimum RSA key size**: RSA keys smaller than 2048 bits are rejected

### URL Security
- **HTTPS validation**: Warnings are logged when HTTP URLs are used for JWKS or introspection endpoints
- **Production recommendation**: Always use HTTPS URLs in production environments

## Vulnerability Disclosure Policy

- We follow a 90-day disclosure timeline
- Critical vulnerabilities may be disclosed sooner with a fix available
- We will credit researchers who report valid vulnerabilities
- We do not pursue legal action against researchers acting in good faith

## Past Security Advisories

No security advisories have been issued for goGuardian.

---

Thank you for helping keep goGuardian and its users safe!
