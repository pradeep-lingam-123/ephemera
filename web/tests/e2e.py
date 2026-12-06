"""Two-browser end-to-end test of the web client against a real relay.

Run a relay with the client and a TURN server first (see web/tests/README.md),
then:  python3 web/tests/e2e.py [http://127.0.0.1:8090]

Against an https:// address the test also asks the browser which TLS key
exchange it negotiated, and fails unless it is E2E_TLS_GROUP (default
X25519MLKEM768). Set E2E_INSECURE_TLS=1 for a certificate from a local CA.

Alice and Bob each get their own browser context, so their own IndexedDB,
keys and WebSocket. Everything between them goes through the relay as
ciphertext; nothing in this test reaches into Rust or bypasses the UI except
to read state for assertions.
"""

import os
import re
import secrets
import sys
import tempfile
import time

from playwright.sync_api import expect, sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8090"
HTTPS = BASE.startswith("https://")
# Set to "tls" when the relay offers only turns: URLs, to prove calls work
# through TURN over TLS (PROTOCOL.md 13.5).
TURN_PROTOCOL = os.environ.get("E2E_TURN_PROTOCOL")
TLS_GROUP = os.environ.get("E2E_TLS_GROUP", "X25519MLKEM768")
INSECURE = os.environ.get("E2E_INSECURE_TLS") == "1"
SHOTS = os.environ.get("E2E_SHOTS", os.path.join(tempfile.gettempdir(), "ephemera-e2e"))
os.makedirs(SHOTS, exist_ok=True)

# A 2x2 PNG, enough for the browser to decode.
PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000002000000020802000000fdd49a73"
    "0000001649444154789c63f8cfc0f01f0418181818fe0300230a04fca6d7c2c70000"
    "000049454e44ae426082"
)


def shot(page, name):
    page.screenshot(path=os.path.join(SHOTS, f"{name}.png"))


def watch_tls(page):
    """Record the TLS parameters Chromium reports for the page itself."""
    seen = {}
    cdp = page.context.new_cdp_session(page)
    cdp.send("Network.enable")

    def on_response(event):
        details = event["response"].get("securityDetails")
        if details and event.get("type") == "Document":
            seen["protocol"] = details.get("protocol")
            seen["group"] = details.get("keyExchangeGroup")

    cdp.on("Network.responseReceived", on_response)
    return seen


def sign_up(page, name):
    page.goto(BASE)
    page.fill("#username", name)
    page.click("#btn-signup")
    expect(page.locator("#shell")).to_be_visible(timeout=20_000)
    expect(page.locator("#status")).to_have_text("online", timeout=15_000)


def open_chat(page, peer):
    page.fill("#new-chat-name", peer)
    page.click("#new-chat button")
    expect(page.locator("#peer-name")).to_have_text(peer)


def send_text(page, text):
    page.fill("#text", text)
    page.click("#btn-send")


def wait_for_chat(page, peer):
    item = page.locator(f'#chats li[data-peer="{peer}"]')
    expect(item).to_be_visible(timeout=15_000)
    item.click()
    expect(page.locator("#peer-name")).to_have_text(peer)


def main():
    suffix = secrets.token_hex(3)
    alice_name, bob_name = f"alice_{suffix}", f"bob_{suffix}"
    errors = []

    with sync_playwright() as p:
        browser = p.chromium.launch(args=[
            "--use-fake-ui-for-media-stream",
            "--use-fake-device-for-media-stream",
        ])
        opts = {"permissions": ["camera", "microphone"], "ignore_https_errors": INSECURE}
        alice = browser.new_context(**opts).new_page()
        bob = browser.new_context(**opts).new_page()
        tls = watch_tls(alice)
        # Record what crosses the socket, as the relay and anyone watching it
        # see it: the size of every envelope sent (decoded from base64), and
        # the field names of every envelope delivered.
        for page in (alice, bob):
            page.add_init_script("""
                window.__envelopeSizes = [];
                window.__deliveredFields = [];
                const send = WebSocket.prototype.send;
                WebSocket.prototype.send = function (data) {
                    try {
                        const f = JSON.parse(data);
                        if (f.type === 'send') window.__envelopeSizes.push(atob(f.body).length);
                    } catch (e) {}
                    return send.call(this, data);
                };
                const Native = window.WebSocket;
                window.WebSocket = class extends Native {
                    constructor(...args) {
                        super(...args);
                        this.addEventListener('message', (e) => {
                            try {
                                const f = JSON.parse(e.data);
                                if (f.type === 'envelope') window.__deliveredFields.push(Object.keys(f).sort().join(','));
                            } catch (err) {}
                        });
                    }
                };
            """)
        for who, page in (("alice", alice), ("bob", bob)):
            page.on("console", lambda m, who=who: m.type == "error" and errors.append(f"{who}: {m.text}"))
            page.on("pageerror", lambda e, who=who: errors.append(f"{who}: {e}"))

        # -- accounts --------------------------------------------------
        sign_up(alice, alice_name)
        sign_up(bob, bob_name)
        print("1. both accounts registered, keys published, sockets online")
        if HTTPS:
            assert tls.get("protocol") == "TLS 1.3", f"TLS: {tls}"
            assert tls.get("group") == TLS_GROUP, f"negotiated {tls.get('group')}, wanted {TLS_GROUP}"
            print(f"   transport: {tls['protocol']}, key exchange {tls['group']}")

        # -- first message: PQXDH through the relay ---------------------
        open_chat(alice, bob_name)
        send_text(alice, "hello bob, this is end-to-end encrypted")
        wait_for_chat(bob, alice_name)
        expect(bob.locator("#messages")).to_contain_text("hello bob, this is end-to-end encrypted")
        expect(alice.locator(".msg.out .meta").last).to_contain_text("delivered", timeout=10_000)
        send_text(bob, "hi alice")
        expect(alice.locator("#messages")).to_contain_text("hi alice", timeout=10_000)
        print("2. first contact (PQXDH) and replies both ways, delivery receipt seen")
        fields = set(bob.evaluate("() => window.__deliveredFields") + alice.evaluate("() => window.__deliveredFields"))
        assert fields == {"body,id,type"}, f"delivered frames carry more than id and body: {fields}"
        print("2a. sealed sender: every delivered frame is {type, id, body}; each side named the sender itself")

        # -- padding: the relay cannot tell a short reply from a paragraph --
        before = alice.evaluate("() => window.__envelopeSizes.length")
        send_text(alice, "ok")
        expect(bob.locator("#messages")).to_contain_text("ok", timeout=10_000)
        paragraph = ("A paragraph a hundred times longer than a two-letter reply, sent to "
                     "check the sizes the relay gets to see. ").ljust(200, ".")
        assert len(paragraph) == 200
        send_text(alice, paragraph)
        expect(bob.locator("#messages")).to_contain_text("the sizes the relay gets to see", timeout=10_000)
        sizes = alice.evaluate(f"() => window.__envelopeSizes.slice({before})")
        assert len(sizes) >= 2 and sizes[0] == sizes[1], f"envelope sizes differ: {sizes}"
        long_text = "z" * 40_000
        alice.fill("#text", long_text)
        alice.click("#btn-send")
        expect(alice.locator("#messages")).to_contain_text("Send it as a file instead", timeout=5_000)
        print(f"2b. padding: 'ok' and a 200-character text both left as {sizes[0]}-byte envelopes; "
              f"a 40,000-character text was refused before encryption")

        # -- safety numbers ---------------------------------------------
        alice.click("#btn-safety")
        a_num = alice.inner_text("#safety-number")
        bob.click("#btn-safety")
        b_num = bob.inner_text("#safety-number")
        assert re.sub(r"\s", "", a_num) == re.sub(r"\s", "", b_num), "safety numbers differ"
        assert len(re.sub(r"\s", "", a_num)) == 60
        shot(alice, "01-safety-number")
        alice.click("#btn-verify")
        bob.click("#btn-verify")
        expect(alice.locator("#peer-badge")).to_have_text("verified")
        print("3. safety numbers match on both sides (60 digits), marked verified")

        # -- attachment -------------------------------------------------
        alice.set_input_files("#file", files=[{"name": "dot.png", "mimeType": "image/png", "buffer": PNG}])
        img = bob.locator(".msg.in img").last
        expect(img).to_be_visible(timeout=15_000)
        assert img.get_attribute("src").startswith("blob:")
        bob.wait_for_function("() => [...document.querySelectorAll('.msg.in img')].some(i => i.naturalWidth === 2)")
        shot(bob, "02-attachment")
        print("4. image sealed, uploaded as an opaque blob, fetched and decrypted")

        # A sender chooses the type. SVG opened in its own tab would run its
        # script on this origin, so it must arrive as an opaque download (T-30).
        svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>document.title='pwned'</script></svg>"
        alice.set_input_files("#file", files=[{"name": "cat.svg", "mimeType": "image/svg+xml", "buffer": svg}])
        link = bob.locator(".msg.in a[download]").last
        expect(link).to_be_visible(timeout=15_000)
        assert bob.locator(".msg.in img").count() == 1, "the SVG was not shown as an image"
        # What "Open link in new tab" does: navigate straight to the blob.
        tab = bob.context.new_page()
        try:
            tab.goto(link.get_attribute("href"), timeout=5_000)
        except Exception:
            pass  # a download aborts the navigation, which is the point
        tab.wait_for_timeout(500)
        assert tab.title() != "pwned", "script in an attachment ran on the app's origin"
        assert tab.evaluate("() => !document.querySelector('svg')"), "the SVG was rendered"
        tab.close()
        print("4a. hostile SVG arrives as an opaque download: not shown as an image, no script when opened in its own tab")

        # -- view once ----------------------------------------------------
        alice.check("#opt-oneview")
        send_text(alice, "view-once secret")
        alice.uncheck("#opt-oneview")
        button = bob.locator("button.ephemeral").last
        expect(button).to_be_visible(timeout=10_000)
        assert "view-once secret" not in bob.inner_text("#messages"), "shown before opening"
        button.click()
        expect(bob.locator("#viewer-content")).to_contain_text("view-once secret")
        shot(bob, "03-view-once")
        bob.click("#btn-viewer-close")
        expect(bob.locator("#messages")).not_to_contain_text("View once")
        expect(alice.locator("#messages")).to_contain_text("view-once message was opened and deleted", timeout=10_000)
        stored = bob.evaluate("() => JSON.stringify(window.ephemera.history)")
        assert "view-once secret" not in stored
        print("5. view-once: hidden until opened, gone after closing, sender's copy deleted too")

        # -- disappearing -------------------------------------------------
        alice.evaluate("""() => {
            const o = document.createElement('option');
            o.value = '2000'; o.textContent = '2 seconds';
            document.getElementById('opt-ttl').append(o);
        }""")
        alice.select_option("#opt-ttl", "2000")
        send_text(alice, "this disappears")
        alice.select_option("#opt-ttl", "0")
        expect(bob.locator("#messages")).to_contain_text("this disappears", timeout=10_000)
        expect(bob.locator("#messages")).not_to_contain_text("this disappears", timeout=6_000)
        print("6. disappearing message removed 2 s after it was viewed")

        # -- persistence: reload restores keys, ratchet and history -------
        bob.reload()
        expect(bob.locator("#status")).to_have_text("online", timeout=15_000)
        wait_for_chat(bob, alice_name)
        expect(bob.locator("#messages")).to_contain_text("hello bob, this is end-to-end encrypted")
        raw = bob.evaluate("""() => new Promise((ok) => {
            const r = indexedDB.open('ephemera');
            r.onsuccess = () => {
                const g = r.result.transaction('kv').objectStore('kv').get('history');
                g.onsuccess = () => ok(new TextDecoder('latin1').decode(g.result.ct));
            };
        })""")
        assert "hello bob" not in raw, "history must be encrypted at rest"
        send_text(alice, "after reload")
        expect(bob.locator("#messages")).to_contain_text("after reload", timeout=10_000)
        print("7. reload: encrypted IndexedDB restored account, ratchet and history")

        # -- call -----------------------------------------------------------
        alice.click("#btn-call")
        expect(bob.locator("#btn-accept")).to_be_visible(timeout=15_000)
        shot(bob, "04-incoming-call")
        bob.click("#btn-accept")
        stats = {}
        deadline = time.time() + 40
        while time.time() < deadline:
            stats = {
                "alice": alice.evaluate("() => window.ephemera.calls.stats()"),
                "bob": bob.evaluate("() => window.ephemera.calls.stats()"),
            }
            ok = all(
                s and s["state"] == "connected"
                and s["frames"]["decrypted"]["video"] > 30
                and s["frames"]["decrypted"]["audio"] > 30
                for s in stats.values()
            )
            if ok:
                break
            time.sleep(1)
        else:
            raise AssertionError(f"call did not carry SFrame media: {stats}")
        for who, s in stats.items():
            assert s["localType"] == "relay", f"{who} used {s['localType']}, not TURN"
            assert s["frames"]["encrypted"]["video"] > 30, who
            if TURN_PROTOCOL:
                assert s["relayProtocol"] == TURN_PROTOCOL, f"{who} reached TURN over {s['relayProtocol']}"
        bob.wait_for_function("() => document.getElementById('remote-video').videoWidth > 0")
        shot(bob, "05-call")
        print(f"8. call connected via TURN relay only (to TURN over {stats['alice']['relayProtocol']}); SFrame frames: "
              f"alice {stats['alice']['frames']}, bob {stats['bob']['frames']}")
        alice.click("#btn-hangup")
        expect(bob.locator("#call-overlay")).to_be_hidden(timeout=10_000)
        expect(bob.locator("#messages")).to_contain_text("Call ended", timeout=5_000)
        print("9. hang-up reached the other side; keys dropped with the worker")

        shot(alice, "06-chat")
        browser.close()

    benign = [e for e in errors if "favicon" not in e]
    assert not benign, "console errors:\n" + "\n".join(benign)
    print(f"All end-to-end checks passed. Screenshots in {SHOTS}")


if __name__ == "__main__":
    main()
