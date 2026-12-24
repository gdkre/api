# Project guidelines

## Rust code style

- Before writing, reviewing, or refactoring Rust code, follow [Google's Rust Style Guide](https://google.github.io/styleguide/rustguide.html).
- Apply the guide's platform-specific rules only to their named platforms, retain this project's Cargo layout, toolchain, and explicit architecture requirements.

## Commit messages

- Format commit subjects as `<module>: <verb> <summary>` in lowercase imperative form (e.g., `ci: fix license-check manifest path`, `plugin-api: add sidebar badge widget`).
- Use the narrowest accurate module prefix (`api`, `plugin-api`, `ffi`, `contracts`, `examples`, `ci`, `docs`, `deps`).

## Temporary files

- Put all temporary files and folders in the project-root `tmp/` directory, keep only `tmp/.gitkeep` in Git.
