# frozen-string-literal: true

require_relative '../../spec_helper'

describe 'Rack::Test::Principal' do
  it 'treats nil and :anonymous as the anonymous principal' do
    Rack::Test::Principal.new.must_be :anonymous?
    Rack::Test::Principal.new(:anonymous).must_be :anonymous?
    Rack::Test::Principal.new('anonymous').must_be :anonymous?
  end

  it 'normalizes string and symbol names' do
    Rack::Test::Principal.new('admin').must_equal Rack::Test::Principal.new(:admin)
  end

  it 'normalizes hash cookies into cookie strings' do
    principal = Rack::Test::Principal.new(:admin, cookies: {'session' => 'a b'})
    principal.cookies.must_equal ['session=a+b']
  end

  it 'rejects identity material for the anonymous principal' do
    proc do
      Rack::Test::Principal.new(nil, headers: {'Authorization' => 'Bearer x'})
    end.must_raise(ArgumentError)
  end

  it 'merges transient headers without changing the declared principal' do
    principal = Rack::Test::Principal.new(:admin, headers: {'Authorization' => 'Bearer admin'})
    scoped = principal.with(headers: {'X-Trace' => 'once'})

    principal.headers.must_equal 'Authorization' => 'Bearer admin'
    scoped.headers.must_equal 'Authorization' => 'Bearer admin', 'X-Trace' => 'once'
  end
end

describe 'Rack::Test::Session#switch_principal' do
  it 'applies headers and cookies together' do
    session = Rack::Test::Session.new(app)
    session.switch_principal Rack::Test::Principal.new(
      :admin,
      headers: {'Authorization' => 'Bearer admin'},
      cookies: {'session' => 'admin-cookie'}
    )

    session.get '/'
    session.last_request.env['HTTP_AUTHORIZATION'].must_equal 'Bearer admin'
    session.last_request.env['HTTP_COOKIE'].must_equal 'session=admin-cookie'
  end

  it 'removes the previous principal headers and cookies' do
    session = Rack::Test::Session.new(app)
    session.switch_principal Rack::Test::Principal.new(:admin, headers: {'Authorization' => 'Bearer admin'})
    session.get '/'

    session.switch_to_anonymous
    session.get '/'
    session.last_request.env.wont_include 'HTTP_AUTHORIZATION'
    session.last_request.env['HTTP_COOKIE'].must_equal ''
  end

  it 'restores cookies issued to a principal when switching back' do
    session = Rack::Test::Session.new(app)
    session.switch_principal Rack::Test::Principal.new(:admin, headers: {'Authorization' => 'Bearer admin'})
    session.get '/cookies/set-simple', 'value' => 'admin-login'
    session.get '/cookies/show'
    session.last_request.cookies.must_equal 'simple' => 'admin-login'

    session.switch_principal Rack::Test::Principal.new(:member, headers: {'Authorization' => 'Bearer member'})
    session.get '/cookies/show'
    session.last_request.cookies.must_equal({})

    session.switch_principal Rack::Test::Principal.new(:admin, headers: {'Authorization' => 'Bearer admin'})
    session.get '/cookies/show'
    session.last_request.cookies.must_equal 'simple' => 'admin-login'
  end

  it 'accepts a name and headers directly' do
    session = Rack::Test::Session.new(app)
    session.switch_principal(:admin, headers: {'Authorization' => 'Bearer direct'}, cookies: {'session' => 'direct'})
    session.get '/'

    session.last_request.env['HTTP_AUTHORIZATION'].must_equal 'Bearer direct'
    session.last_request.env['HTTP_COOKIE'].must_equal 'session=direct'
  end

  it 'removes an Authorization header set through #authorize when switching to anonymous' do
    session = Rack::Test::Session.new(app)
    session.basic_authorize 'admin', 'secret'
    session.get '/'
    session.last_request.env['HTTP_AUTHORIZATION'].must_equal "Basic #{['admin:secret'].pack('m0')}"

    session.switch_to_anonymous
    session.get '/'
    session.last_request.env.wont_include 'HTTP_AUTHORIZATION'
  end

  it 'keeps cookies issued during a principal block for a later switch back' do
    session = Rack::Test::Session.new(app)
    admin = Rack::Test::Principal.new(:admin, headers: {'Authorization' => 'Bearer admin'})
    member = Rack::Test::Principal.new(:member, headers: {'Authorization' => 'Bearer member'})

    session.switch_principal admin
    session.with_principal(member) do |scoped|
      scoped.get '/cookies/set-simple', 'value' => 'member-login'
    end

    session.with_principal(member) do |scoped|
      scoped.get '/cookies/show'
      scoped.last_request.cookies.must_equal 'simple' => 'member-login'
    end

    session.switch_principal admin
    session.get '/cookies/show'
    session.last_request.cookies.must_equal({})
  end

  it 'does not keep a header added to a principal for one block' do
    session = Rack::Test::Session.new(app)
    admin = Rack::Test::Principal.new(:admin, headers: {'Authorization' => 'Bearer admin'})
    member = Rack::Test::Principal.new(:member, headers: {'Authorization' => 'Bearer member'})

    session.switch_principal admin
    session.get '/'
    session.last_request.env['HTTP_AUTHORIZATION'].must_equal 'Bearer admin'

    session.with_principal(member) do |scoped|
      scoped.header 'X-Trace', 'once'
      scoped.get '/'
      scoped.last_request.env['HTTP_AUTHORIZATION'].must_equal 'Bearer member'
      scoped.last_request.env['HTTP_X_TRACE'].must_equal 'once'
    end

    session.get '/'
    session.last_request.env['HTTP_AUTHORIZATION'].must_equal 'Bearer admin'
    session.last_request.env.wont_include 'HTTP_X_TRACE'
  end
end

describe 'Rack::Test::Methods#with_principal' do
  it 'switches admin, member, and anonymous across three requests' do
    principal :admin, headers: {'Authorization' => 'Bearer admin-token'}, cookies: {'session' => 'admin-cookie'}
    principal :member, headers: {'Authorization' => 'Bearer member-token'}, cookies: {'session' => 'member-cookie'}
    principal :anonymous

    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    with_principal(:admin) { get '/' }
    with_principal(:member) { get '/' }
    with_principal(:anonymous) { get '/' }

    envs[0]['HTTP_AUTHORIZATION'].must_equal 'Bearer admin-token'
    envs[0]['HTTP_COOKIE'].must_equal 'session=admin-cookie'

    envs[1]['HTTP_AUTHORIZATION'].must_equal 'Bearer member-token'
    envs[1]['HTTP_COOKIE'].must_equal 'session=member-cookie'

    envs[2].wont_include 'HTTP_AUTHORIZATION'
    envs[2]['HTTP_COOKIE'].must_equal ''
  end

  it 'keeps a member-only header out of the later admin request' do
    principal :admin, headers: {'Authorization' => 'Bearer admin-token'}
    principal :member, headers: {'Authorization' => 'Bearer member-token'}

    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    with_principal(:admin) { get '/' }
    with_principal(:member, headers: {'X-Trace-Id' => 'member-check'}) { get '/' }
    with_principal(:admin) { get '/' }

    envs[1]['HTTP_X_TRACE_ID'].must_equal 'member-check'

    envs[2]['HTTP_AUTHORIZATION'].must_equal 'Bearer admin-token'
    envs[2].wont_include 'HTTP_X_TRACE_ID'
  end

  it 'restores the current session after the block' do
    get '/'
    default_env = last_request.env
    default_env['PATH_INFO'].must_equal '/'

    with_principal(:admin) { get '/admin' }

    last_request.env.must_be_same_as default_env
    last_request.env['PATH_INFO'].must_equal '/'
  end

  it 'lets an old named session keep its own login' do
    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    with_session(:legacy) do
      basic_authorize 'legacy', 'secret'
      get '/login'
    end

    with_principal(:legacy) { get '/reuse' }

    envs[1]['HTTP_AUTHORIZATION'].must_equal "Basic #{['legacy:secret'].pack('m0')}"
  end

  it 'lets a directly used named session keep its own login' do
    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    rack_test_session(:direct).basic_authorize 'direct', 'secret'
    rack_test_session(:direct).get '/login'

    with_principal(:direct) { get '/reuse' }

    envs[1]['HTTP_AUTHORIZATION'].must_equal "Basic #{['direct:secret'].pack('m0')}"
  end

  it 'does not share cookies between a declared principal and an existing named session' do
    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    with_session(:shared_name) do
      set_cookie 'session=legacy-cookie'
      get '/login'
    end

    principal :shared_name, headers: {'Authorization' => 'Bearer declared'}
    with_principal(:shared_name) { get '/' }

    envs[1]['HTTP_COOKIE'].must_equal ''
    envs[1]['HTTP_AUTHORIZATION'].must_equal 'Bearer declared'
  end

  it 'keeps a named principal active inside a nested with_session' do
    principal :admin, headers: {'Authorization' => 'Bearer admin-token'}

    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    with_principal(:admin) do
      with_session(:scratch) { get '/scratch' }
      get '/admin'
    end

    envs[0]['HTTP_AUTHORIZATION'].must_be_nil
    envs[1]['HTTP_AUTHORIZATION'].must_equal 'Bearer admin-token'
  end

  it 'keeps a header passed to the anonymous principal out of the next admin request' do
    principal :admin, headers: {'Authorization' => 'Bearer admin-token'}

    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    with_principal(:admin) { get '/' }
    with_principal(:anonymous, headers: {'X-Trace-Id' => 'anon-check'}) { get '/' }
    with_principal(:admin) { get '/' }

    envs[1].wont_include 'HTTP_AUTHORIZATION'
    envs[1]['HTTP_X_TRACE_ID'].must_equal 'anon-check'
    envs[2]['HTTP_AUTHORIZATION'].must_equal 'Bearer admin-token'
    envs[2].wont_include 'HTTP_X_TRACE_ID'
  end

  it 'does not let an anonymous request inherit the admin login' do
    principal :admin, headers: {'Authorization' => 'Bearer admin-token'}, cookies: {'session' => 'admin'}

    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    with_principal(:admin) { get '/' }
    with_principal(:anonymous) { get '/' }
    with_principal(:admin) { get '/' }

    envs[1].wont_include 'HTTP_AUTHORIZATION'
    envs[1]['HTTP_COOKIE'].must_equal ''
    envs[2]['HTTP_AUTHORIZATION'].must_equal 'Bearer admin-token'
    envs[2]['HTTP_COOKIE'].must_equal 'session=admin'
  end

  it 'starts a principal with its declared cookies' do
    principal :admin, cookies: {'session' => 'declared'}

    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    with_principal(:admin) { get '/' }

    envs[0]['HTTP_COOKIE'].must_equal 'session=declared'
  end

  it 'keeps cookies set during a principal block with that principal' do
    principal :admin, cookies: {'session' => 'declared'}

    envs = []
    define_singleton_method(:app) do
      proc do |env|
        envs << env
        [200, {}, []]
      end
    end

    with_principal(:admin) do
      set_cookie 'extra=1'
      get '/'
    end

    with_principal(:admin) { get '/' }

    envs[1]['HTTP_COOKIE'].must_equal 'extra=1; session=declared'
  end
end
