# frozen_string_literal: true

RSpec.describe "Container component admission" do
  let(:cleanable_modules) { %i[Approved Other Test] }

  let(:root) { SPEC_ROOT.join("fixtures/admission").realpath }

  let(:container) {
    root_path = root
    container_class = Class.new(Dry::System::Container) do
      configure do |config|
        config.root = root_path

        config.component_dirs.add "approved" do |dir|
          dir.namespaces.add_root(key: "approved", const: "approved")
          dir.admission = proc do |component|
            component.real_file_path.to_s.include?("admission/approved/")
          end

          # The assembler resolves a dependency from the container at assembly time.
          dir.instance = proc do |component|
            if component.key == "approved.assembler"
              component.loader.require!(component)
              component.loader.constant(component).new(container_class)
            else
              component.loader.call(component)
            end
          end
        end

        config.component_dirs.add "other" do |dir|
          dir.namespaces.add_root(key: "other", const: "other")
          dir.admission = proc do |component|
            component.identifier.key == "other.approver"
          end
        end
      end
    end

    container_class
  }

  before do
    $admission_events = []
  end

  after do
    $admission_events = nil
  end

  def loaded?(*event)
    $admission_events.include?([:loaded, *event])
  end

  def created?(*event)
    $admission_events.include?([:created, *event])
  end

  context "lazy resolution before finalization" do
    it "loads and creates only the admitted component" do
      expect(container["approved.widget"].token).to eq :approved

      expect(loaded?(:approved_widget)).to be true
      expect(created?(:approved_widget)).to be true

      expect(loaded?(:other_widget)).to be false
      expect(created?(:other_widget)).to be false
    end

    it "raises and produces no load-time side effect for a denied component" do
      expect { container["approved.side_effect"] }.not_to raise_error
      expect(loaded?(:side_effect)).to be true

      expect { container["other.widget"] }.to raise_error(
        Dry::System::ComponentNotAdmittedError, /other\.widget/
      )

      expect(loaded?(:other_widget)).to be false
      expect(created?(:other_widget)).to be false
    end

    it "does not admit a same-named component from another dir via its identifier" do
      container["approved.widget"]

      expect { container["other.widget"] }.to raise_error(
        Dry::System::ComponentNotAdmittedError
      )
    end

    it "admits a component from another dir when its own key is approved" do
      expect(container["other.approver"]).to be_an_instance_of Other::Approver
    end

    it "keeps a previously-created component usable after a denial" do
      widget = container["approved.widget"]
      expect(widget).to be_an_instance_of Approved::Widget

      assembler = container["approved.assembler"]

      expect(assembler.denied).to be_a Dry::System::ComponentNotAdmittedError
      expect(loaded?(:other_widget)).to be false

      # The earlier component keeps working, untouched by the denial.
      expect(container["approved.widget"]).to be_an_instance_of Approved::Widget
      expect(container["approved.widget"].token).to eq :approved
    end
  end

  context "finalization" do
    it "registers admitted components and rejects denied ones on resolution" do
      container.finalize!

      expect(container["approved.widget"].token).to eq :approved
      expect(loaded?(:approved_widget)).to be true
      expect(created?(:approved_widget)).to be true

      expect { container["other.widget"] }.to raise_error(
        Dry::System::ComponentNotAdmittedError
      )
      expect(loaded?(:other_widget)).to be false
    end
  end

  context "indirect lookup from an admitted component" do
    it "denies the dependency without loading it or invalidating existing state" do
      expect(container["approved.widget"].token).to eq :approved

      error = container["approved.assembler"].denied

      expect(error).to be_a Dry::System::ComponentNotAdmittedError
      expect(error.message).to match(/other\.widget/)
      expect(loaded?(:other_widget)).to be false
      expect(container["approved.widget"].token).to eq :approved
    end
  end
end
