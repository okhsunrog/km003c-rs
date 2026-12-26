//! The link page `/c/{id}`: a preview for chat apps, then the web app.
//!
//! Chat apps and social sites read the Open Graph and Twitter tags for the
//! preview. A browser runs the script, which replaces the page with the
//! web app and carries over the fragment (`#t=…`, `#msg=…`), which the
//! server never sees. Without scripts, a meta refresh goes to the web app
//! without the fragment.

/// What a link page shows.
#[derive(Debug, Clone)]
pub struct LinkPage<'a> {
    pub title: &'a str,
    pub description: &'a str,
    /// This page's own address, for `og:url`.
    pub page_url: &'a str,
    /// The web app address to send visitors to, without a fragment.
    pub web_app_link: &'a str,
}

impl LinkPage<'_> {
    pub fn render(&self) -> String {
        let title = escape(self.title);
        let description = escape(self.description);
        let page_url = escape(self.page_url);
        let web_app = escape(self.web_app_link);
        // Inside a script element only `</` could end it early; JSON with
        // `<` escaped cannot contain that.
        let web_app_js = serde_json::to_string(self.web_app_link)
            .unwrap_or_else(|_| "\"\"".into())
            .replace('<', "\\u003c");
        format!(
            r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{title}</title>
<meta name="description" content="{description}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="KM003C recording">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<meta property="og:url" content="{page_url}">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="{title}">
<meta name="twitter:description" content="{description}">
<script>location.replace({web_app_js} + location.hash);</script>
<noscript><meta http-equiv="refresh" content="0; url={web_app}"></noscript>
</head>
<body>
<h1>{title}</h1>
<p>{description}</p>
<p><a href="{web_app}">Open the recording in the web app</a></p>
</body>
</html>
"#
        )
    }
}

/// A page for a capture that does not exist or was deleted.
pub fn not_found() -> String {
    "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\">\
     <title>Recording not found</title></head>\n<body><h1>Recording not found</h1>\
     <p>This recording does not exist or was deleted.</p></body>\n</html>\n"
        .to_string()
}

/// Escape text for HTML content and double-quoted attributes.
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_user_text() {
        let page = LinkPage {
            title: "<script>alert(1)</script> \"quoted\"",
            description: "a & b",
            page_url: "https://pd.example/c/abc",
            web_app_link: "https://app.example/?share=abc</script>",
        }
        .render();
        assert!(!page.contains("<script>alert"));
        assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt; &quot;quoted&quot;"));
        assert!(page.contains("a &amp; b"));
        assert!(page.contains(r#"location.replace("https://app.example/?share=abc\u003c/script>" + location.hash)"#));
        assert_eq!(page.matches("</script>").count(), 1);
        assert!(page.contains(r#"<meta property="og:url" content="https://pd.example/c/abc">"#));
    }
}
