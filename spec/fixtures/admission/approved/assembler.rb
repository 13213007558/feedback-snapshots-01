$admission_events << [:loaded, :approved_assembler] unless $admission_events.include?([:loaded, :approved_assembler])

module Approved
  class Assembler
    attr_reader :widget, :denied

    # Resolves its dependency indirectly from the container, as an injected
    # dependency would.
    def initialize(container)
      $admission_events << [:created, :approved_assembler]

      begin
        @widget = container["other.widget"]
      rescue Dry::System::ComponentNotAdmittedError => error
        @denied = error
      end
    end
  end
end
