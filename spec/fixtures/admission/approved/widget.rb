$admission_events << [:loaded, :approved_widget] unless $admission_events.include?([:loaded, :approved_widget])

module Approved
  class Widget
    attr_reader :token

    def initialize
      $admission_events << [:created, :approved_widget]
      @token = :approved
    end
  end
end
