# frozen_string_literal: true

require "json"
require "fileutils"
require_relative "fixture"

# Builds the small, re-runnable fixture artifacts:
#   timeline.json  full machine-readable per-hop record
#   hops.ndjson    one JSON object per hop
#   timeline.md    operator-facing per-hop table
#   REPORT.md      attribution findings and limits
module ReferrerAttribution
  module Build
    module_function

    def write(directory)
      data = ReferrerAttribution.timeline
      FileUtils.mkdir_p(directory)
      File.write(File.join(directory, "timeline.json"), JSON.pretty_generate(data) + "\n")
      File.write(File.join(directory, "hops.ndjson"), hops_ndjson(data))
      File.write(File.join(directory, "timeline.md"), timeline_markdown(data))
      File.write(File.join(directory, "REPORT.md"), report(data))
      data
    end

    def hops_ndjson(data)
      data["paths"].flat_map { |path| path["hops"] }.map { |hop| JSON.generate(hop) }.join("\n") + "\n"
    end

    def timeline_markdown(data)
      lines = [
        "# Per-hop timeline",
        "",
        "Generated offline by `build.rb`; no sockets and no browser.",
        "Only approved target and path codes appear in these records.",
        "",
        "| Path | Hop | Executed | From | To | Status | App `Referrer-Policy` | Middleware `Referrer-Policy` | Attribution |",
        "| --- | ---: | :---: | --- | --- | ---: | --- | --- | --- |",
      ]
      data["paths"].each do |path|
        path["hops"].each do |hop|
          lines << [
            "`#{path["path"]}`",
            hop["hop"],
            hop["executed"] ? "yes" : "no",
            code(hop["from_target"]),
            code(hop["to_target"]),
            hop.dig("middleware_response", "status") || "—",
            header(hop, "app_response"),
            header(hop, "middleware_response"),
            hop["attribution"],
          ].join(" | ").prepend("| ").concat(" |")
        end
      end
      lines.join("\n") + "\n"
    end

    def report(data)
      executed = data["paths"].sum { |path| path["hops"].count { |hop| hop["executed"] } }
      missing = data["paths"].sum { |path| path["hops"].count { |hop| !hop["executed"] } }
      default_hops = data["paths"].flat_map { |path| path["hops"] }.select { |hop| hop["attribution"] == "default_policy" }
      named_hops = data["paths"].flat_map { |path| path["hops"] }.select { |hop| hop["attribution"] == "named_override" }

      lines = [
        "# Referrer-Policy attribution report",
        "",
        "## Scope",
        "",
        "This fixture runs two fictional Rack applications in-process through",
        "`SecureHeaders::Middleware`. It records, for each hop, the response produced by the",
        "application and the response after middleware processing. It is evidence about local",
        "HTTP-shaped responses only; it is not evidence about a real browser's referrer behavior.",
        "",
        "Paths:",
        "",
        "- `PATH-A`: relay step 1 uses named override `relay_private`; step 2 uses the default.",
        "- `PATH-B`: relay step 1 uses the default; step 2 uses named override `relay_private`.",
        "- `CONTROL`: goes straight from `EDGE-1` to `LANDING-1`; the two relay hops never execute.",
        "",
        "All three paths end at the same terminal target, `LANDING-1`.",
        "",
        "## Actually confirmable policy and response provenance",
        "",
        "Set-by values are `middleware_overwrite` when the middleware replaced an application header,",
        "`middleware_added` when it added one where none existed, and `app` when the two match.",
        "",
        "| Path | Hop | Target | Wire policy | App header | Set by | Attribution |",
        "| --- | ---: | --- | --- | --- | --- | --- |",
      ]

      data["paths"].each do |path|
        path["hops"].each do |hop|
          next unless hop["executed"]

          lines << "| `#{path["path"]}` | #{hop["hop"]} | `#{hop["to_target"] || hop["from_target"]}` | " \
            "#{hop.dig("provenance", "middleware_header")} | #{hop.dig("provenance", "app_header")} | " \
            "#{hop.dig("provenance", "set_by")} | #{hop["attribution"]} |"
        end
      end

      lines.concat([
        "",
        "Confirmable from the recorded responses:",
        "",
        "- #{default_hops.length} executed hops carried the global default policy.",
        "- #{named_hops.length} executed hops carried a named override.",
        "- Every executed hop's wire header overwrites an application-supplied header, so the",
        "  response provenance is `middleware_overwrite`; the app did not supply the final value.",
        "- `CONTROL` has #{missing} planned relay hops with no response and no attributable policy.",
        "",
        "`config_basis` comes from fixture instrumentation, because an HTTP header value alone cannot",
        "distinguish \"default\" from \"named override.\" The fixture knows which per-request override it",
        "invoked; a responder reading only HTTP headers does not.",
        "",
        "## Missing intermediate evidence",
        "",
        "`CONTROL` records hops 2 and 3 as `executed: false`, with null application and middleware",
        "responses and `attribution: unattributable`. No global default is assumed for those hops.",
        "Absence of a response is recorded as absence, not backfilled.",
        "",
        "## False-attribution checks",
        "",
        "`check.rb` rejects these mutations:",
        "",
        "- Copying `LANDING-1`'s middleware header into earlier hops: `final_header_copied` and",
        "  `middleware_policy_mismatch`.",
        "- Filling a missing relay record with the global default: `missing_hop_executed`,",
        "  `missing_hop_has_response`, and `missing_global_default_injected`.",
        "- Replacing a named override with the default: `named_override_replaced_with_default` and",
        "  `middleware_policy_mismatch`.",
        "",
        "## Not decidable from this local HTTP evidence",
        "",
        "- Whether a browser sends a `Referer` header at all, and what value it sends.",
        "- Whether a `Referrer-Policy` on a redirect response governs the redirected request, the next",
        "  navigation, or both. Redirect handling is browser- and context-dependent.",
        "- Policy precedence when multiple `Referrer-Policy` headers or multiple policy tokens are present.",
        "- Whether the policy affects subresources, preloads, workers, form submissions, or cross-origin",
        "  redirects the way an operator expects.",
        "- Effects of browser cache, redirect cache, service workers, extensions, user settings, HSTS,",
        "  mixed-content rules, TLS state, or user agent bugs.",
        "",
        "Do not cite a terminal page's header as proof of an earlier hop's policy. At most it is evidence",
        "for the terminal response that carries it.",
        "",
        "## Counts",
        "",
        "- Executed hop records: #{executed}",
        "- Missing intermediate hop records: #{missing}",
      ])
      lines.join("\n") + "\n"
    end

    def header(hop, side)
      value = hop.dig(side, "headers", "referrer-policy")
      value || "—"
    end

    def code(value)
      value ? "`#{value}`" : "—"
    end
  end
end
