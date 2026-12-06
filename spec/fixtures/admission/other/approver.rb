$admission_events << [:loaded, :other_approver] unless $admission_events.include?([:loaded, :other_approver])

module Other
  class Approver
    def initialize
      $admission_events << [:created, :other_approver]
    end
  end
end
