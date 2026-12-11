# frozen_string_literal: false
module DRb
  class DRbObject # :nodoc:
    def ==(other)
      return false unless DRbObject === other
      (@uri == other.__drburi) && ref_eq?(@ref, other.__drbref)
    end

    def hash
      [@uri, hash_ref(@ref)].hash
    end

    alias eql? ==

    private

    # A nil reference means "the front object currently published".  A
    # front generation reference names one particular publication of the
    # front object.  Treat them as referring to the same thing so a stub
    # created from a URI (nil reference) compares equal to a stub the
    # server handed out for its current front.
    def ref_eq?(mine, theirs)
      return true if mine.equal?(theirs)
      if DRbFrontRef.ref?(mine)
        return true if theirs.nil?
        return DRbFrontRef.ref?(theirs) && mine == theirs
      elsif DRbFrontRef.ref?(theirs)
        return true if mine.nil?
        return false
      end
      mine == theirs
    end

    # Front references hash like nil so equal objects hash equally.
    def hash_ref(ref)
      DRbFrontRef.ref?(ref) ? nil : ref
    end
  end
end
