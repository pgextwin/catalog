# Accessibility Statement — pgextwin Catalog Website & CLI

> Bilingual pair: [日本語 (`site/ja/docs/accessibility.md`)](../../ja/docs/accessibility.md) | Docs Hub: `site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Our Commitment

pgextwin aims to keep its bilingual (English and Japanese) Catalog Website and command-line documentation readable, lightweight, and accessible to developers and operators using assistive technologies, keyboard-only navigation, screen readers, and terminal tools.

## 2. Website Accessibility Design Practices

- **Semantic HTML**: Clear heading hierarchy (`h1`–`h3`), structural landmarks, and explicit document language attributes (`lang="en"` and `lang="ja"`).
- **Keyboard & Screen-Reader Friendly**: Static HTML without mandatory client-side JavaScript traps, descriptive link text, and clearly structured tables and code blocks.
- **Visual Clarity**: High-contrast text and responsive layouts that remain legible when zoomed in modern desktop and mobile browsers.

## 3. CLI Readability & Machine-Readable Output

Under the verified CLI 1.0 contract (`pgextwin.catalog.feed/v1`), `pgextwin list`, `pgextwin download`, and `pgextwin verify` provide plain-text terminal output as well as structured `--json` output, along with `pgextwin --version` and `pgextwin COMMAND --help`, so users relying on screen readers, braille displays, or custom terminal formatters can inspect results reliably without color-only indicators.

## 4. Conformance Note

The static website is designed with widely recognized web accessibility guidelines (such as WCAG 2.1 Level AA principles) in mind. **No third-party formal conformance audit, certification, or completed VPAT/ACR is claimed.**

## 5. Feedback & Related Documents

The project does not publish a personal email address. If you encounter an accessibility barrier on `https://pgextwin.github.io/catalog` or in CLI output, please report it via `https://github.com/pgextwin/catalog/issues` (using `.github/ISSUE_TEMPLATE/bug_report_en.md`) or GitHub Discussions, including the page path or CLI command and your browser, terminal, or assistive-technology details.

- **Companion policy documents**: [privacy.md](privacy.md) | [terms.md](terms.md)
- **Related documentation**: `site/en/docs/index.md` | `https://github.com/pgextwin/build/blob/main/SUPPORT.md` | `CODE_OF_CONDUCT.md` | `docs/website/website-copy-en.md`
