# Contributing to goGuardian

First off, thank you for considering contributing to goGuardian! It's people like you that make goGuardian such a great tool.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [How Can I Contribute?](#how-can-i-contribute)
- [Development Setup](#development-setup)
- [Pull Request Process](#pull-request-process)
- [Style Guidelines](#style-guidelines)

## Code of Conduct

This project and everyone participating in it is governed by our [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code.

## Getting Started

### Prerequisites

- Go 1.21 or higher
- Make (optional, for using Makefile commands)
- golangci-lint (for linting)

### Fork and Clone

1. Fork the repository on GitHub
2. Clone your fork locally:
   ```bash
   git clone https://github.com/YOUR-USERNAME/goGuardian.git
   cd goGuardian
   ```
3. Add the upstream repository:
   ```bash
   git remote add upstream https://github.com/keksclan/goGuardian.git
   ```

## How Can I Contribute?

### Reporting Bugs

Before creating bug reports, please check the existing issues to avoid duplicates. When you create a bug report, include as many details as possible:

- **Use a clear and descriptive title**
- **Describe the exact steps to reproduce the problem**
- **Provide specific examples** (code snippets, configuration)
- **Describe the behavior you observed and what you expected**
- **Include Go version and OS information**

### Suggesting Enhancements

Enhancement suggestions are tracked as GitHub issues. When creating an enhancement suggestion:

- **Use a clear and descriptive title**
- **Provide a detailed description of the proposed feature**
- **Explain why this enhancement would be useful**
- **Include code examples if applicable**

### Pull Requests

1. Create a new branch from `main`:
   ```bash
   git checkout -b feature/your-feature-name
   ```
2. Make your changes
3. Add tests for any new functionality
4. Ensure all tests pass
5. Submit a pull request

## Development Setup

### Install Dependencies

```bash
go mod download
```

### Running Tests

```bash
# Run all tests
make test

# Run tests with race detector
make test-race

# Run tests with coverage
make cover
```

### Linting

```bash
# Install golangci-lint if not already installed
go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest

# Run linter
make lint
```

### Building

```bash
make build
```

## Pull Request Process

1. **Update documentation**: If you're adding new features, update the README.md and relevant documentation.

2. **Add tests**: All new features must include tests. Bug fixes should include a test that would have caught the bug.

3. **Follow the style guide**: Ensure your code follows the project's coding conventions.

4. **Write meaningful commit messages**: Use clear, descriptive commit messages.

5. **Keep PRs focused**: One PR should address one concern. If you have multiple unrelated changes, submit separate PRs.

6. **Update the CHANGELOG**: Add an entry describing your changes under the "Unreleased" section.

### Commit Message Format

We follow conventional commits:

```
<type>(<scope>): <description>

[optional body]

[optional footer]
```

Types:
- `feat`: A new feature
- `fix`: A bug fix
- `docs`: Documentation changes
- `style`: Code style changes (formatting, etc.)
- `refactor`: Code refactoring
- `test`: Adding or updating tests
- `chore`: Maintenance tasks

Examples:
```
feat(jwt): add support for ES384 algorithm
fix(cache): resolve race condition in TTL cache
docs: update configuration examples
```

## Style Guidelines

### Go Code Style

- Follow the official [Go Code Review Comments](https://github.com/golang/go/wiki/CodeReviewComments)
- Use `gofmt` and `goimports` for formatting
- Keep functions small and focused
- Write clear, self-documenting code
- Add comments for complex logic

### Testing

- Write table-driven tests where appropriate
- Use meaningful test names that describe the scenario
- Test both success and error cases
- Aim for high test coverage on critical paths

### Documentation

- Update GoDoc comments for exported functions, types, and methods
- Keep examples in documentation up to date
- Use clear, concise language

## Project Structure

```
goGuardian/
├── adapters/           # Framework-specific adapters
│   ├── fiber/          # Fiber middleware
│   ├── grpc/           # gRPC interceptors
│   └── http/           # net/http middleware
├── examples/           # Example applications
├── internal/           # Internal packages (not for external use)
│   ├── cache/          # Caching implementations
│   ├── crypto/         # Cryptographic utilities
│   ├── httpc/          # HTTP client utilities
│   ├── jwt/            # JWT validation logic
│   ├── opaque/         # Opaque token introspection
│   └── token/          # Token extraction utilities
├── pkg/                # Public packages
│   ├── claims/         # Claims management
│   ├── config/         # Configuration loading
│   ├── ctx/            # Context utilities
│   ├── log/            # Logging interfaces
│   └── metrics/        # Prometheus metrics
├── goguardian.go       # Main entry point
├── validator.go        # Validator implementation
└── errors.go           # Error definitions
```

## Questions?

If you have questions, feel free to open an issue with the "question" label.

Thank you for contributing! 🎉
