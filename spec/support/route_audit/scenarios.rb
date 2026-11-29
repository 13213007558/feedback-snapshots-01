# frozen_string_literal: true

module RouteAudit
  class Scenario
    attr_reader :name, :log, :router

    def initialize(name, log, router)
      @name = name
      @log = log
      @router = router
    end
  end

  module Scenarios
    module_function

    # Deployment before the admin entry was withdrawn.
    #
    # GET and POST on the same nested admin path intentionally exercise the method gate: the
    # read action and the admin action share a path, and only the method selects the action.
    def before
      log = DispatchLog.new
      show = Reports::Show.new(log)
      approve = Reports::Approve.new(log)
      export = Reports::Export.new(log)

      router = Hanami::Router.new do
        scope "admin" do
          scope "reports" do
            get  "/:id",        to: show,    id: /\d+/, as: :report
            post "/:id",        to: approve, id: /\d+/, as: :approve
            get  "/:id/export", to: export,  id: /\d+/, as: :export
          end
        end
      end

      Scenario.new(:before, log, router)
    end

    # Deployment under review: the admin entry is gone, while the read action is still used by
    # the approved public entry. The nested reports prefix and the numeric id condition remain.
    def after
      log = DispatchLog.new
      show = Reports::Show.new(log)
      export = Reports::Export.new(log)

      router = Hanami::Router.new do
        scope "reports" do
          get "/:id",        to: show,   id: /\d+/, as: :report
          get "/:id/export", to: export, id: /\d+/, as: :report_export
        end
      end

      Scenario.new(:after, log, router)
    end
  end
end
