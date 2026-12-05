module Net; class SCP

  class Error < RuntimeError; end

  # Raised when a transfer is run with a strict {Net::SCP::Scope} and at least
  # one member the state machine actually processed was outside the scope.
  class ScopeError < Error; end

end; end