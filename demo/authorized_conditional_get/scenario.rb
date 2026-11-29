# frozen_string_literal: true

# Runnable, self-checking demonstration of access-aware conditional GET.
#
# It uses only in-memory Rack requests and the gems already available to this
# repository's `.feedback` bundle. Run from the repository root:
#
#   sh .feedback/ruby-env.sh ruby demo/authorized_conditional_get/scenario.rb
#
# The same document version (`v1`) is served throughout; only the access rule
# changes. The assertions are on the final response headers (status, ETag,
# Cache-Control, Vary, diagnostic) and on the business work log (which
# representation the action actually produced).

require_relative "authorized_conditional_get"

include AuthorizedConditionalGet

DOCUMENT = Document.new(
  version: "v1",
  summary: "Quarterly report - summary",
  detail: "Quarterly report - full detail, including unreleased figures"
)

DIRECTORY = Directory.new(true)
WORK_LOG = WorkLog.new
ACTION = ShowDocument.new(directory: DIRECTORY, document: DOCUMENT, work_log: WORK_LOG)
APP = ReadRoute.new(ACTION)

PASSED = []
FAILED = []

def check(label, condition, detail = nil)
  if condition
    PASSED << label
    puts "ok   - #{label}"
  else
    FAILED << label
    puts "FAIL - #{label}#{detail ? " (#{detail})" : ""}"
  end
end

def show(label, result)
  puts format(
    "%-44s status=%-3s etag=%-20s cache-control=%-30s vary=%-24s diag=%s",
    label, result[:status], result[:etag].inspect, result[:cache_control].inspect,
    result[:vary].inspect, result[:diagnostic].inspect
  )
end

puts "############ Phase 1 - approved actor gets detail, then a 304 hit ############"
DIRECTORY.allow!
WORK_LOG.reset!
first = Client.get(APP, actor: "alice")
show("alice first request", first)
check("approved actor receives full detail", first[:status] == 200 && first[:body] == DOCUMENT.detail)
check("detail is private and not stored", first[:cache_control].include?("private"))
check("detail ETag carries the permission variant", first[:etag].include?("detail"))
check("response advertises the request inputs it depends on", first[:vary] == AuthorizedConditionalGet::VARY)
check("business ran on the first request", WORK_LOG.last && WORK_LOG.last[:representation] == :detail)

WORK_LOG.reset!
hit = Client.get(APP, actor: "alice", if_none_match: first[:etag])
show("alice conditional request (unchanged)", hit)
check("unchanged permission produces a genuine 304", hit[:status] == 304)
check("304 keeps the detail ETag", hit[:etag] == first[:etag])
check("304 keeps the private cache policy", hit[:cache_control].include?("private"))
check("304 reports a hit diagnostically", hit[:diagnostic] == "revalidate:hit")
check("business ran even for the 304 (revalidated before the 304)", WORK_LOG.last && WORK_LOG.last[:representation] == :detail)

puts
puts "############ Phase 2 - access is tightened; alice revalidates the old detail tag ############"
DIRECTORY.deny!
WORK_LOG.reset!
revoked = Client.get(APP, actor: "alice", if_none_match: first[:etag])
show("alice conditional after revocation", revoked)
check("revoked actor cannot get a 304 for the old detail", revoked[:status] == 200)
check("revoked actor receives the public summary", revoked[:body] == DOCUMENT.summary)
check("old detail tag is rejected as a representation change", revoked[:diagnostic] == "revalidate:variant_changed")
check("response switches to the public cache policy", revoked[:cache_control].include?("public"))
check("response ETag switches to the public variant", revoked[:etag] == "v1.summary")
check("business executed the summary branch after revocation",
      WORK_LOG.last && WORK_LOG.last[:representation] == :summary)

puts
puts "############ Phase 2b - revoked actor explicitly asks for detail ############"
WORK_LOG.reset!
denied = Client.get(APP, actor: "alice", representation: "detail", if_none_match: first[:etag])
show("alice asks for detail after revocation", denied)
check("denied detail request is 403, never a 304", denied[:status] == 403)
check("denied response says access must be re-requested",
      denied[:diagnostic] == "access:re_request")
check("denied response is not cacheable", denied[:cache_control] == "private, no-store")
check("denied response advertises the access inputs",
      denied[:vary] == AuthorizedConditionalGet::VARY)
check("business executed the denied branch", WORK_LOG.last && WORK_LOG.last[:representation] == :denied)

puts
puts "############ Phase 3 - anonymous caller keeps using the public cache ############"
WORK_LOG.reset!
public_first = Client.get(APP)
show("anonymous first request", public_first)
check("anonymous receives the summary", public_first[:status] == 200 && public_first[:body] == DOCUMENT.summary)
check("summary is publicly cacheable", public_first[:cache_control].include?("public"))
check("anonymous ETag carries the public variant", public_first[:etag] == "v1.summary")

WORK_LOG.reset!
public_hit = Client.get(APP, if_none_match: public_first[:etag])
show("anonymous conditional request", public_hit)
check("public cache hit is still a 304", public_hit[:status] == 304)
check("public 304 keeps public cacheability", public_hit[:cache_control].include?("public"))
check("public 304 reports a hit", public_hit[:diagnostic] == "revalidate:hit")
check("public hit ran the summary branch", WORK_LOG.last && WORK_LOG.last[:representation] == :summary)

puts
puts "############ Phase 4 - access restored; old detail tag validates again ############"
DIRECTORY.allow!
WORK_LOG.reset!
restored = Client.get(APP, actor: "alice", if_none_match: first[:etag])
show("alice conditional after restore", restored)
check("restored actor gets a 304 with the original detail tag", restored[:status] == 304)
check("restored 304 keeps the detail ETag", restored[:etag] == first[:etag])
check("restored 304 keeps the private policy", restored[:cache_control].include?("private"))
check("restored 304 ran the detail branch", WORK_LOG.last && WORK_LOG.last[:representation] == :detail)

puts
puts "############ Cross-variant checks ############"
# Access is tightened again for this check. An anonymous caller must not be
# able to validate an ETag that was issued for the detail representation.
DIRECTORY.deny!
WORK_LOG.reset!
leak = Client.get(APP, if_none_match: first[:etag])
show("anonymous presents the detail ETag", leak)
check("anonymous cannot validate a detail tag", leak[:status] == 200)
check("anonymous receives only the summary", leak[:body] == DOCUMENT.summary)
check("representation change is visible to on-call", leak[:diagnostic] == "revalidate:variant_changed")

puts
puts "#{PASSED.size} checks passed, #{FAILED.size} failed"
exit(FAILED.empty? ? 0 : 1)
