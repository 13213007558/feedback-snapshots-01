# Records a load-time side effect that must never happen for a denied component.
$admission_events << [:side_effect, :other_denied] unless $admission_events.include?([:side_effect, :other_denied])

module Approved
  class SideEffect
  end
end
