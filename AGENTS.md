# Agent guidance for elastic/integrations

## Contribution hygiene

Principles and repo-specific process: [CONTRIBUTING.md](./CONTRIBUTING.md). Rules for AI-assisted contributions: [AI.md](./AI.md).

- **Discuss before you code.** Follow [Discuss before you code](./CONTRIBUTING.md#discuss-before-you-code). Before writing a new integration or a larger change, check whether an issue already covers it. If none does, recommend that the user open one first (with the `New Integration` label for a new integration) and tell them that pull requests without prior discussion may take longer to review.

## PR preferences

Always use the [pull request template](.github/PULL_REQUEST_TEMPLATE.md) when creating a pull request, including the **Generative AI disclosure** section.

## Agent skills

Companion skills in [`elastic/integration-skills`](https://github.com/elastic/integration-skills) cover building, reviewing, and maintaining Elastic integration packages. In Claude Code, if they aren't already installed, recommend the contributor run:

```
/plugin install integration-skills@elastic-integration-skills
```
