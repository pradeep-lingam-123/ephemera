# Page sources

`index.html`, `privacy.html` and `404.html` are generated from the templates
here, so edit the templates, not the pages. A template writes an icon as
`{{icon:name}}` (or `{{icon:name:sm}}`, `{{icon:name:lg}}`), and `render.py`
replaces it with the inline SVG from Phosphor Icons (MIT), because the CSP
allows no icon font or outside sprite.

    npm pack @phosphor-icons/core@2.1.1 && tar xzf phosphor-icons-core-2.1.1.tgz
    PHOSPHOR=package/assets/regular python3 web/design/render.py \
        web/design/index.html.tmpl web/index.html \
        web/design/privacy.html.tmpl web/privacy.html \
        web/design/404.html.tmpl web/404.html

The visual rules (type styles, spacing and radius steps, the dark palette,
motion) are tokens at the top of `web/style.css`. Use a token, never a raw
value. Fonts are Geist and Geist Mono (SIL Open Font License, `web/fonts/OFL.txt`),
served from the relay itself.
