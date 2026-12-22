//! `<IfModule !mod_x.c>` holds a fallback for servers without the module. It used to apply
//! next to the block for servers that have it (#1495).
use hj_rewrite::Htaccess;

/// The file `symfony/apache-pack` installs, comments removed.
const SYMFONY: &str = r"
DirectoryIndex index.php
<IfModule mod_negotiation.c>
    Options -MultiViews
</IfModule>
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{REQUEST_URI}::$0 ^(/.+)/(.*)::\2$
    RewriteRule .* - [E=BASE:%1]
    RewriteCond %{HTTP:Authorization} .+
    RewriteRule ^ - [E=HTTP_AUTHORIZATION:%0]
    RewriteCond %{ENV:REDIRECT_STATUS} =\x22\x22
    RewriteRule ^index\.php(?:/(.*)|$) %{ENV:BASE}/$1 [R=301,L]
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ %{ENV:BASE}/index.php [L]
</IfModule>
<IfModule !mod_rewrite.c>
    <IfModule mod_alias.c>
        RedirectMatch 307 ^/$ /index.php/
    </IfModule>
</IfModule>
";

fn redirects(text: &str, path: &str) -> bool {
    Htaccess::parse(text)
        .unwrap()
        .alias_redirect(path, "GET", |rest| rest.to_string())
        .is_some()
}

#[test]
fn symfonys_fallback_redirect_does_not_apply() {
    assert!(!redirects(SYMFONY, "/"));
    let without = SYMFONY.replace("!mod_rewrite.c", "!mod_unknown.c");
    assert!(redirects(&without, "/"));
}

#[test]
fn a_negated_block_applies_only_for_a_module_httpjet_lacks() {
    let file =
        |condition: &str| format!("<IfModule {condition}>\nRedirect 302 /a /b\n</IfModule>\n");
    for condition in [
        "!mod_rewrite.c",
        "!rewrite_module",
        "!mod_alias.c",
        "!mod_authz_core.c",
        "!LiteSpeed",
    ] {
        assert!(!redirects(&file(condition), "/a"), "{condition}");
    }
    for condition in [
        "mod_rewrite.c",
        "!mod_security2.c",
        "!mod_php.c",
        "mod_unknown.c",
    ] {
        assert!(redirects(&file(condition), "/a"), "{condition}");
    }
}

#[test]
fn the_skipped_block_ends_at_its_own_closing_tag() {
    let text = "<ifmodule !mod_rewrite.c>\n<IfModule mod_alias.c>\nRedirect 302 /a /b\n</IfModule>\n\
                Redirect 302 /c /d\n<Files x>\nRequire all denied\n</Files>\n</ifmodule>\n\
                Redirect 302 /e /f\n<Files y>\nRequire all denied\n</Files>\n";
    assert!(!redirects(text, "/a"));
    assert!(!redirects(text, "/c"));
    assert!(redirects(text, "/e"));
    let h = Htaccess::parse(text).unwrap();
    assert!(!h.is_forbidden("/x", "x"));
    assert!(h.is_forbidden("/y", "y"));
}

/// Apache refuses such a file; the cache then denies the directory.
#[test]
fn a_skipped_block_must_still_balance() {
    for text in [
        "<IfModule !mod_rewrite.c>\nRequire all denied\n",
        "<IfModule !mod_rewrite.c>\n<Files x>\n</IfModule>\n",
        "<IfModule !mod_rewrite.c>\n</Files>\n</IfModule>\n",
    ] {
        assert!(Htaccess::parse(text).is_err(), "{text}");
    }
}
