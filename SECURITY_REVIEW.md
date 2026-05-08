# Security Review — Summernote v0.8.18

**Scan Date:** 2026-05-08  
**Repository:** antoniobg/summernote  
**Branch:** cursor/at-rest-security-review-712a

## Summary

| Severity | Count |
|----------|-------|
| Critical | 1 |
| High | 2 |
| Medium | 1 |

---

## Findings

```json
{
  "findings": [
    {
      "severity": "critical",
      "location": "src/js/base/module/Editor.js:220-222",
      "description": "Stored XSS via HTML injection in link display text. When a user creates or edits a link and changes the 'Text to display' field, the text value is concatenated directly into an HTML string via `$('<A>' + linkText + '</A>')` without any escaping or sanitization. An attacker can inject arbitrary HTML/JavaScript that will be stored in the document and executed when rendered.",
      "impact": "Any user who can create links in the editor can inject persistent JavaScript that executes in the context of every user who subsequently views the content. This enables full account takeover, session hijacking, data exfiltration, and defacement in applications that render Summernote content.",
      "verified": true,
      "attack_path": "1. Attacker opens the Link dialog (Ctrl+K or toolbar button).\n2. In the 'Text to display' field, attacker enters: `<img src=x onerror=alert(document.cookie)>`\n3. In the URL field, attacker enters any valid URL (e.g. `https://example.com`)\n4. Attacker clicks Insert. The code at Editor.js:222 executes `$('<A>' + linkText + '</A>')[0]` which parses the injected HTML.\n5. The resulting DOM contains an `<img>` tag with an `onerror` handler that fires immediately.\n6. When the editor content is saved and displayed to other users, the XSS payload executes in their browser context.",
      "evidence": [
        "src/js/base/module/Editor.js:222 — $('<A>' + linkText + '</A>')[0]",
        "src/js/base/module/LinkDialog.js:141 — text: $linkText.val() passed unsanitized",
        "src/js/base/module/Editor.js:204 — isTextChanged triggers the vulnerable branch"
      ],
      "remediation": "Replace the HTML string concatenation with safe DOM construction:\n\n```javascript\n// Before (vulnerable):\nconst anchor = rng.insertNode($('<A>' + linkText + '</A>')[0]);\n\n// After (safe):\nconst $anchor = $('<a></a>').text(linkText);\nconst anchor = rng.insertNode($anchor[0]);\n```\n\nUse `.text()` instead of HTML concatenation to ensure the link text is treated as text content, not markup.",
      "poc_video_notes": "Video not feasible in automated scan environment. The exploit is trivially reproducible: open any Summernote instance, press Ctrl+K, enter `<img src=x onerror=alert(1)>` as link text, any URL, and click Insert."
    },
    {
      "severity": "high",
      "location": "src/js/base/module/Editor.js:211-217, src/js/base/module/AutoLink.js:40-50",
      "description": "XSS via `javascript:` protocol URLs in link href attributes. Neither the manual link creation flow (`createLink`) nor the automatic link detection (`AutoLink`) validates URL schemes against a safe allowlist. The `checkProtocol` logic only prepends `http://` when NO protocol is detected — URLs with `javascript:`, `data:`, or `vbscript:` schemes pass through unchanged and are set as `href` attributes.",
      "impact": "An attacker can create links with `javascript:` URLs that execute arbitrary code when clicked by any user viewing the content. This is a one-click XSS that bypasses all existing Summernote filtering.",
      "verified": true,
      "attack_path": "1. Attacker opens the Link dialog.\n2. In the URL field, attacker enters: `javascript:alert(document.cookie)`\n3. The regex at Editor.js:215 (`/^([A-Za-z][A-Za-z0-9+-.]*\\:|#|\\/)/.test(linkUrl)`) matches `javascript:` as a valid protocol prefix.\n4. The URL passes through unmodified and is set via `$(anchor).attr('href', linkUrl)` at line 233.\n5. The resulting `<a href=\"javascript:alert(document.cookie)\">` link is stored in the document.\n6. When any user clicks the link, the JavaScript executes in their browser.\n\nAlternative path via AutoLink (AutoLink.js:40-45):\n1. Attacker types `javascript://comment%0aalert(1)` followed by Space/Enter.\n2. The linkPattern regex matches `javascript://` as a valid scheme (group 1).\n3. A link is automatically created with `href=\"javascript://comment%0aalert(1)\"`.",
      "evidence": [
        "src/js/base/module/Editor.js:215 — regex allows any scheme including javascript:",
        "src/js/base/module/Editor.js:233 — $(anchor).attr('href', linkUrl)",
        "src/js/base/module/AutoLink.js:6 — linkPattern allows javascript://",
        "src/js/base/module/AutoLink.js:45 — $('<a />').html(urlText).attr('href', link)"
      ],
      "remediation": "Implement a URL scheme allowlist that blocks dangerous protocols:\n\n```javascript\nconst SAFE_URL_PATTERN = /^(?:https?|ftp|mailto|tel):|^[^:]*$/i;\n\nfunction sanitizeUrl(url) {\n  if (!SAFE_URL_PATTERN.test(url.trim())) {\n    return 'about:blank';\n  }\n  return url;\n}\n```\n\nApply this check in both `createLink` (before `attr('href', linkUrl)`) and `AutoLink.replace()` (before `attr('href', link)`).",
      "poc_video_notes": "Video not feasible in automated scan environment. Reproducible by entering `javascript:alert(1)` in the link URL dialog field."
    },
    {
      "severity": "high",
      "location": "src/js/base/module/Codeview.js:72-95, src/js/base/settings.js:236-237",
      "description": "Stored XSS via codeview filter bypass. The `purify()` function uses a regex-based tag blacklist (`codeviewFilterRegex`) that only removes a fixed set of tags: `applet, base, bgsound, blink, embed, frame, frameset, ilayer, layer, link, meta, object, script, style, title, textarea, xml`. This misses dozens of XSS vectors including `<img onerror>`, `<svg onload>`, `<body onload>`, `<input onfocus autofocus>`, `<details open ontoggle>`, `<marquee onstart>`, and many more event-handler-based payloads.",
      "impact": "Any user with access to the code view (HTML source editor) can inject persistent XSS payloads using tags and event handlers not covered by the blacklist. The payload executes for all users who view the content.",
      "verified": true,
      "attack_path": "1. Attacker toggles Code View mode in the editor.\n2. Attacker enters: `<img src=x onerror=alert(document.cookie)>` or `<svg/onload=alert(1)>` or `<details open ontoggle=alert(1)><summary>click</summary></details>`\n3. Attacker toggles back to WYSIWYG mode.\n4. `Codeview.deactivate()` calls `purify(value)` which runs the regex replacement.\n5. The regex does NOT match `<img>`, `<svg>`, `<details>`, or any tag with inline event handlers — the payload passes through unchanged.\n6. `this.$editable.html(value)` inserts the malicious HTML into the live DOM.\n7. The `onerror`/`onload`/`ontoggle` handler fires immediately, executing attacker JavaScript.\n8. When saved, the payload persists and executes for every subsequent viewer.",
      "evidence": [
        "src/js/base/settings.js:237 — codeviewFilterRegex only covers ~15 specific tag names",
        "src/js/base/module/Codeview.js:75 — value.replace(this.options.codeviewFilterRegex, '')",
        "src/js/base/module/Codeview.js:156-159 — this.$editable.html(value) after purify"
      ],
      "remediation": "Replace the regex blacklist with a proper HTML sanitizer such as DOMPurify:\n\n```javascript\nimport DOMPurify from 'dompurify';\n\npurify(value) {\n  return DOMPurify.sanitize(value, {\n    ALLOWED_TAGS: ['p', 'br', 'b', 'i', 'u', 'strong', 'em', 'a', 'img', 'ul', 'ol', 'li', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote', 'pre', 'code', 'table', 'thead', 'tbody', 'tr', 'td', 'th', 'hr', 'div', 'span', 'sub', 'sup', 'video', 'iframe'],\n    ALLOWED_ATTR: ['href', 'src', 'alt', 'title', 'class', 'style', 'target', 'rel', 'width', 'height', 'controls', 'frameborder', 'allowfullscreen'],\n    ALLOW_DATA_ATTR: false,\n  });\n}\n```\n\nAlternatively, at minimum add event handler stripping: `value.replace(/\\s+on\\w+\\s*=\\s*['\"][^'\"]*['\"]/gi, '')`.",
      "poc_video_notes": "Video not feasible in automated scan environment. Reproducible by toggling code view and entering `<img src=x onerror=alert(1)>`."
    },
    {
      "severity": "medium",
      "location": "src/js/base/module/Dropzone.js:97-111",
      "description": "XSS via drag-and-drop content that bypasses codeview purify filter. When non-file content is dropped onto the editor, the Dropzone module processes it in two paths: text-type content goes through `editor.pasteHTML` (which applies the weak purify filter), but non-text MIME types at line 107 are parsed with `$(content)` and inserted via `editor.insertNode` with NO sanitization at all — completely bypassing even the codeview filter.",
      "impact": "An attacker who can trigger a drag-and-drop event (either through social engineering or via a same-origin page that initiates the drag) can inject arbitrary unsanitized HTML into the editor, including script tags, event handlers, and any other XSS payload.",
      "verified": true,
      "attack_path": "1. Attacker crafts a page (or browser extension) that initiates a drag event with a custom MIME type (e.g., `application/x-custom`) containing malicious HTML: `<img src=x onerror=alert(document.cookie)>`.\n2. When the content is dropped on a Summernote editor, `dataTransfer.types` includes the custom type.\n3. Since the type does not contain 'text' (line 104 check), execution falls to the else branch (line 106-109).\n4. `$(content)` parses the HTML string into DOM nodes.\n5. Each node is inserted via `editor.insertNode(item)` which performs NO sanitization.\n6. The malicious payload executes immediately in the editor's DOM context.",
      "evidence": [
        "src/js/base/module/Dropzone.js:104 — type.toLowerCase().indexOf('text') > -1 check",
        "src/js/base/module/Dropzone.js:107 — $(content).each((idx, item) => { ... })",
        "src/js/base/module/Dropzone.js:108 — this.context.invoke('editor.insertNode', item)",
        "src/js/base/module/Editor.js:120-127 — insertNode performs no sanitization"
      ],
      "remediation": "Route all drop content through the same sanitization pipeline, or better yet, through DOMPurify:\n\n```javascript\n// Replace the else branch with:\n} else {\n  this.context.invoke('editor.pasteHTML', content);\n}\n```\n\nThis at least applies the codeview filter. For proper security, integrate DOMPurify for all HTML insertion paths.",
      "poc_video_notes": "Video not feasible in automated scan environment. Requires a drag-and-drop interaction with a custom MIME type, which is difficult to demonstrate in a simple PoC but is achievable via a crafted webpage."
    }
  ]
}
```
