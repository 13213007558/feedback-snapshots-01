# frozen_string_literal: true
require 'net/smtp'
require 'test/unit'

module Net
  class SMTP
    class TestDeliveryState < Test::Unit::TestCase
      def test_states_are_frozen_singletons
        assert_same DeliveryState::IDLE, DeliveryState.idle
        assert_same DeliveryState::SENDING, DeliveryState.sending
        assert_same DeliveryState::AMBIGUOUS, DeliveryState.ambiguous
        assert_same DeliveryState::CONFIRMED, DeliveryState.confirmed
        [DeliveryState.idle, DeliveryState.sending,
         DeliveryState.ambiguous, DeliveryState.confirmed].each do |state|
          assert_predicate state, :frozen?
        end
      end

      def test_predicates
        assert_predicate DeliveryState.idle, :idle?
        assert_predicate DeliveryState.sending, :sending?
        assert_predicate DeliveryState.ambiguous, :ambiguous?
        assert_predicate DeliveryState.confirmed, :confirmed?
      end

      def test_only_early_states_are_safe_to_retry
        assert_predicate DeliveryState.idle, :safe_to_retry?
        assert_predicate DeliveryState.sending, :safe_to_retry?
        assert_not_predicate DeliveryState.ambiguous, :safe_to_retry?
        assert_not_predicate DeliveryState.confirmed, :safe_to_retry?
      end

      def test_message_helpers
        assert_predicate DeliveryState.ambiguous, :message_ambiguous?
        assert_not_predicate DeliveryState.ambiguous, :message_confirmed?
        assert_predicate DeliveryState.confirmed, :message_confirmed?
        assert_not_predicate DeliveryState.confirmed, :message_ambiguous?
      end

      def test_to_s_and_inspect
        assert_equal 'ambiguous', DeliveryState.ambiguous.to_s
        assert_match(/ambiguous/, DeliveryState.ambiguous.inspect)
      end

      def test_new_smtp_session_starts_idle
        smtp = Net::SMTP.new('localhost', 25)
        assert_same DeliveryState.idle, smtp.delivery_state
        assert_predicate smtp.delivery_state, :safe_to_retry?
      end

      def test_ambiguous_marker_contract
        error = EOFError.new.extend(Net::SMTPAmbiguousDeliveryError)
        assert_kind_of Net::SMTPAmbiguousDeliveryError, error
        assert_predicate error, :message_ambiguous?
        assert_not_predicate error, :message_confirmed?
        assert_not_predicate error, :safe_to_retry?
      end

      def test_confirmed_marker_contract
        error = IOError.new.extend(Net::SMTPConfirmedDeliveryError)
        assert_kind_of Net::SMTPConfirmedDeliveryError, error
        assert_predicate error, :message_confirmed?
        assert_not_predicate error, :message_ambiguous?
        assert_not_predicate error, :safe_to_retry?
      end

      def test_plain_transport_error_has_no_marker_and_is_retryable
        error = EOFError.new
        assert_not_kind_of Net::SMTPAmbiguousDeliveryError, error
        assert_not_kind_of Net::SMTPConfirmedDeliveryError, error
        assert_not_respond_to error, :safe_to_retry?
      end
    end
  end
end
