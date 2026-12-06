$admission_events << [:loaded, :other_widget] unless $admission_events.include?([:loaded, :other_widget])

module Other
  class Widget
    attr_reader :token

    def initialize
      $admission_events << [:created, :other_widget]
      @token = :other
    end
  end
end
