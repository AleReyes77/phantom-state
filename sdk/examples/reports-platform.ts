/**
 * The reports platform of examples/confused-deputy-cache.yaml, built with the SDK.
 *
 *   npx tsx sdk/examples/reports-platform.ts > model.yaml && phantom scan model.yaml
 */
import { SecurityModel } from "../src/index.js";

export function reportsPlatform(): SecurityModel {
  return new SecurityModel("Reports platform (built with the SDK)", "Confused deputy plus a shared edge cache.")
    .tenants("acme", "globex")
    .role("viewer", ["reports:read"])
    .role("hr-analyst", ["payroll:read"], { inherits: ["viewer"] })
    .user("alice", { roles: ["hr-analyst"], tenant: "acme" })
    .user("bob", { roles: ["viewer"], tenant: "acme" })
    .user("mallory", { roles: ["viewer"], tenant: "globex" })
    .resource("acme-payroll", { tenant: "acme", read: "payroll:read", sensitivity: "critical" })
    .resource("acme-q3-sales", { tenant: "acme", read: "reports:read", sensitivity: "medium" })
    .service("reports-api", ["reports:read", "payroll:read"])
    .service("report-renderer")
    .service("edge-cache")
    .store("rendered-cache", "global")
    .endpoint("get-report", {
      service: "reports-api",
      route: "GET /reports/{id}",
      authorize: { permission: "reports:read" },
      effects: [{ forward: { to: "render", identity: "service" } }],
    })
    .endpoint("render", {
      service: "report-renderer",
      kind: "internal",
      route: "POST /internal/render",
      authorize: { permission: "resource.read", subject: "identity" },
      effects: ["disclose", { cache: "rendered-cache" }],
    })
    .endpoint("cached-report", {
      service: "edge-cache",
      route: "GET /cdn/reports/{id}",
      effects: [{ serve: "rendered-cache" }],
    })
    .lifecycle({ logout: true, revocation: false });
}

const isMain = typeof process !== "undefined" && process.argv[1]?.replace(/\\/g, "/").endsWith("examples/reports-platform.ts");
if (isMain) process.stdout.write(reportsPlatform().toYAML());
