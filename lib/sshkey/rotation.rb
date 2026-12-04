# frozen_string_literal: true

require "json"
require "digest"
require "time"

require_relative "../sshkey"
require_relative "rotation/clock"
require_relative "rotation/material"
require_relative "rotation/tool"
require_relative "rotation/report"

class SSHKey
  # Public-key rotation workflow built on top of the {SSHKey} parser/exporter.
  #
  # The platform layer treats the exported SSH wire blob (and its SHA-256
  # fingerprint) as the *actual identity* of a registered key. Submitted text,
  # serialization format and comment are metadata: resubmitting the same blob
  # through another material format, or changing the note, never opens a new
  # rotation generation. Only a genuinely different public key advances the
  # generation of a principal, and two generations may coexist inside the
  # configured parallel window.
  module Rotation
    VERSION = "1.0.0"

    # Raised when an approval action cannot be applied to a submission.
    class ApprovalError < SSHKey::Error; end
  end
end
