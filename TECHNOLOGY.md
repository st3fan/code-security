# Technology

## Local development

Code Security is a local experiment. Use Python 3.13 or newer with type annotations. Manage the Python environment and dependencies with uv. Prefer the standard library and add dependencies only when the experiment needs them.

## Testing and quality

Write tests with pytest. Use Ruff for linting and formatting. Run the tests, lint checks, and formatting checks in GitHub Actions.

## Packaging and distribution

Clone the repository from GitHub and run the code directly from the checkout. This keeps experiments easy to change without building or publishing a package. Hosting and deployment do not apply while the code runs locally.
