# 🛡️ HTTP Header Analyzer & CSP Builder Studio

> Visual Content Security Policy (CSP) generator. Toggle directive presets, input custom domains, audit rules vulnerability grades client-side, and export compiled header statements.

**CSP Studio** is a zero-dependency, pure client-side utility designed to handle security headers configurations. It compiles structured HTTP source directives (default-src, script-src, style-src, connect-src), matches values, audits security warnings indices, and outputs secure configs.

---

## ⭐ Why Star This Project?
If you're using this tool to secure websites from XSS, build Content Security Policies, or audit HTTP response headers, **please give it a star!** Your star helps show appreciation and keeps the repository active.

---

## ✨ Features

- 🛡️ **Interactive CSP Configurator**: Select directive source presets (like `'self'`, `'unsafe-inline'`, `'none'`) or add custom scopes easily.
- ⚙️ **Directives supported**: Full configurations checks for fallback roots (`default-src`), javascript assets (`script-src`), stylesheet links (`style-src`), and API requests (`connect-src`).
- 🚨 **Security Risk Grade Auditor**: Dynamic warnings panel checks for vulnerabilities (XSS, eval blocks, wildcard domains) displaying High/Medium indicators.
- 📋 **CSP Header Exporter**: One-click action to copy complete, production-ready `Content-Security-Policy` header declarations.
- 🔒 **100% Client-Side**: Safe details parameters. All audit checks happen in the local browser.

---

## 🚀 Quick Start (Run Locally)

Since CSP Studio is a static single-page app, you can run it locally in seconds:

1. **Clone the repository**:
   ```bash
   git clone https://github.com/bruh74392-collab/csp-security-studio.git
   cd csp-security-studio
   ```

2. **Open in browser**:
   Simply open `index.html` directly in your browser:
   ```bash
   # On macOS
   open index.html
   ```

3. **Or run with a local server (Optional)**:
   ```bash
   python -m http.server 8000
   ```
   Then open `http://localhost:8000`.

---

## 🛠️ Built With

- **HTML5 native checkbox elements**: Directives presets triggers.
- **Vanilla ES6+ JavaScript**: Security rules analyzers and header compiles.

---

## 📄 License

MIT License. Feel free to modify and share!
