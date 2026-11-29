# frozen_string_literal: true

module Zip
  # A DecryptionPolicy describes how the encrypted members of an archive are
  # supplied with the credentials needed to read them. It exists so that a
  # single archive can mix entries that use different passwords without a
  # credential ever being shared between members.
  #
  # Three sources of credentials are supported, consulted in this order for
  # every encrypted entry that is opened:
  #
  # 1. +credentials+ - a per-entry map of entry name to password or ready-made
  #    decrypter. A match here always wins.
  # 2. +provider+ - a callable asked for a credential only for entries whose
  #    names appear in +allowed_entries+. It is never called for any other
  #    member.
  # 3. +default_decrypter+ - a single decrypter shared by every remaining
  #    encrypted entry. This preserves the traditional whole-archive
  #    configuration. It only applies when no +provider+ is given: once a
  #    provider is configured, the allowlist is enforced strictly and an entry
  #    that is neither in +credentials+ nor in +allowed_entries+ raises
  #    CredentialNotAllowedError rather than silently falling back.
  #
  # No decrypter is ever retained between members. Each call to #decrypter_for
  # builds a fresh decrypter from the relevant password, so the key state
  # established for one member can never be reused for another. A decrypter
  # supplied directly (through +credentials+ or +default_decrypter+) is handed
  # back as-is, since ownership of that object stays with the caller.
  class DecryptionPolicy
    # @param credentials [Hash] entry name to password string or decrypter.
    # @param provider [#call, nil] asked for a credential as
    #   `call(entry_name)` for members listed in +allowed_entries+.
    # @param allowed_entries [Array, nil] the only entry names the +provider+
    #   may be asked for. Required when a +provider+ is given.
    # @param default_decrypter [Zip::Decrypter, nil] whole-archive fallback,
    #   used only when no +provider+ is configured.
    def initialize(credentials: {}, provider: nil, allowed_entries: nil,
                   default_decrypter: nil)
      @credentials = credentials || {}
      @provider = provider
      @allowed_entries = allowed_entries && allowed_entries.map(&:to_s)
      @default_decrypter = default_decrypter

      validate!
    end

    # Resolves the decrypter to use for +entry+. Returns nil when the entry
    # is not encrypted or when no credential is available for it, leaving the
    # caller to raise its existing "password required" error.
    #
    # +fallback_decrypter+ is returned for an entry the policy does not cover
    # (only meaningful when no +provider+ is configured). It never overrides a
    # credential resolved through +credentials+ or the +provider+.
    def decrypter_for(entry, fallback_decrypter: nil)
      return nil unless entry.encrypted?

      name = entry.name.to_s

      if @credentials.key?(name)
        build_decryption(entry, @credentials[name])
      elsif @provider.nil?
        @default_decrypter || fallback_decrypter
      elsif allowed?(name)
        build_decryption(entry, @provider.call(name))
      else
        # Never consult the provider for a member that is not on its
        # allowlist, and do not let a whole-archive default stand in for a
        # credential the policy was explicitly forbidden from requesting.
        raise CredentialNotAllowedError, name
      end
    end

    private

    def validate!
      return if @provider.nil?

      raise ArgumentError, 'provider must respond to #call' unless @provider.respond_to?(:call)
      if @allowed_entries.nil?
        raise ArgumentError, 'allowed_entries is required when a provider is given'
      end
    end

    def allowed?(name)
      @allowed_entries.include?(name)
    end

    def build_decryption(entry, credential)
      return nil if credential.nil?
      return credential if credential.kind_of?(Decrypter)

      if entry.aes?
        AESDecrypter.new(credential, entry.extra[:aes].encryption_strength)
      else
        TraditionalDecrypter.new(credential)
      end
    end
  end
end
