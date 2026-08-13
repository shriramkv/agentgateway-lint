# agentgateway-lint

A static linter for [agentgateway](https://agentgateway.dev) configuration files.
It reads a config once, checks it for structural mistakes and security or hygiene
problems, and prints an A-F grade with actionable findings. It is built to sit in
CI as a gate before a config reaches a running gateway.

agentgateway is part of the [Agentic AI Foundation (AAIF)](https://aaif.io). It
routes agent traffic (MCP servers, LLM providers, A2A, plain HTTP) through one
config file made of binds, listeners, routes, backends, and policies. That single
file is powerful and easy to get subtly wrong, which is the gap this tool fills.

## Why

agentgateway validates that a config is well formed before it loads, but it does
not tell you that your CORS policy is dangerously open, that an LLM backend is
exposed with no auth or rate limit, or that a secret is pasted in plaintext. Those
are the mistakes that cost you. agentgateway-lint reviews for them statically, so
the feedback arrives in a pull request instead of in production.

## Install

No dependencies are required for the core. Python 3.9 or newer.

```bash
git clone https://github.com/shriramkv/agentgateway-lint.git
cd agentgateway-lint
python3 -m agentgateway_lint samples/risky.yaml
```

YAML input works out of the box for block-style configs via a small built-in
reader. If [PyYAML](https://pypi.org/project/PyYAML/) is installed it is used
automatically for full YAML coverage. JSON configs (which agentgateway treats as
equivalent) always work with zero dependencies.

## Usage

```bash
agentgateway-lint CONFIG [--format console|json|markdown|badge]
                         [--min-grade A|B|C|D|F]
                         [--max-errors N] [--max-warnings N]
```

Examples:

```bash
# Human readable review
agentgateway-lint config.yaml

# Fail CI unless the config grades B or better
agentgateway-lint config.yaml --min-grade B

# Machine readable output for dashboards
agentgateway-lint config.yaml --format json

# A shields.io endpoint badge you can commit and render in a README
agentgateway-lint config.yaml --format badge > badge.json
```

Exit codes: `0` clean or within gates, `1` a gate failed (or an error-level
finding with no explicit gate set), `2` the file was missing or unparseable.

## What it checks

Structure

- config has `binds` or `gateways`, and each bind has a valid, unique port
- listeners declare a known protocol and use `routes` vs `tcpRoutes` correctly
- routes actually serve something (a backend, or a `directResponse`)
- static backend hosts look like `host:port`

Security and hygiene

- CORS wildcard origin, flagged as an error when combined with credentials
- MCP or LLM backends exposed with no auth policy on the route or listener
- LLM backends with no rate limit, the denial-of-wallet risk
- secrets written as literals instead of env references such as `$OPENAI_API_KEY`
- admin endpoint bound to all interfaces
- sensitive backends served over plain HTTP, and missing structured logging

Every rule is tolerant of unknown fields. agentgateway moves quickly, so
unrecognised keys are left alone rather than treated as errors.

## Grading

Each finding carries a weight by severity (error, warning, info). The score starts
at 100 and subtracts weights, then maps to a letter: A is 90+, B 80+, C 70+, D 60+,
and F below. An empty or unparseable config grades F outright.

## CI

```yaml
- name: Lint agentgateway config
  run: |
    pip install .
    agentgateway-lint config.yaml --min-grade B
```

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT. See [LICENSE](LICENSE).
