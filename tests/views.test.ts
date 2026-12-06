import { describe, expect, test } from "bun:test";
import { renderAuthorizeConsent, renderAuthorizeSuccess } from "../src/oauth/views.js";

describe("renderAuthorizeSuccess", () => {
  test("escapes < in the JS-embedded redirect URL (no </script> breakout)", async () => {
    const res = renderAuthorizeSuccess("myapp:callback</script><script>alert(1)</script>");
    const html = await res.text();
    expect(res.status).toBe(200);
    expect(html).not.toContain("</script><script>alert(1)</script>");
    expect(html).toContain("\\u003c/script>");
  });

  test("escapes the redirect URL in the meta-refresh attribute", async () => {
    const res = renderAuthorizeSuccess("myapp:callback</script><script>alert(1)</script>");
    const html = await res.text();
    expect(html).toContain("&lt;/script&gt;");
  });
});

describe("renderAuthorizeConsent", () => {
  test("always names the redirect destination and embeds the transaction token", async () => {
    const html = await renderAuthorizeConsent("txn-token-123", {
      redirectUri: "https://evil.example.com/cb",
      clientName: "Claude",
    }).text();
    expect(html).toContain("<strong>evil.example.com</strong>");
    expect(html).toContain('name="transaction" value="txn-token-123"');

    const claudeHtml = await renderAuthorizeConsent("txn-token-456", {
      redirectUri: "https://claude.ai/api/mcp/auth_callback",
      clientName: "Claude",
    }).text();
    expect(claudeHtml).toContain("<strong>claude.ai</strong>");
  });

  test("escapes the destination like everything else on the page", async () => {
    const html = await renderAuthorizeConsent("txn-token-789", {
      redirectUri: "myapp://<img src=x onerror=alert(1)>/cb",
    }).text();
    expect(html).not.toContain("<img");
  });
});
