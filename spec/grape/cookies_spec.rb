# frozen_string_literal: true

describe Grape::Cookies do
  subject(:cookies) { described_class.new('existing' => 'value') }

  def intents(deleted_only: false)
    [].tap { |out| cookies.response_cookies(deleted_only:) { |name, value| out << [name, value] } }
  end

  it 'reads the cookies the request sent' do
    expect(cookies['existing']).to eq('value')
  end

  it 'yields a written cookie once' do
    cookies[:session] = 'token'

    expect(intents).to eq([['session', 'token']])
  end

  it 'yields a written cookie again when it is overwritten in the same scope' do
    cookies[:session] = 'first'
    cookies[:session] = 'second'

    expect(intents).to eq([['session', 'second']])
  end

  it 'yields a deletion with the attributes it was deleted under' do
    cookies.delete :session, path: '/app'

    expect(intents).to eq(
      [['session', { path: '/app', value: '', max_age: '0', expires: Time.at(0) }]]
    )
  end

  it 'collapses a deletion then a grant in the same scope to the grant' do
    cookies.delete :session, path: '/app'
    cookies[:session] = { value: 'new', path: '/app' }

    expect(intents).to eq([['session', { value: 'new', path: '/app' }]])
  end

  it 'keeps the deletion for an error response after a grant in the same scope' do
    cookies.delete :session, path: '/app'
    cookies[:session] = { value: 'new', path: '/app' }

    expect(intents(deleted_only: true)).to eq(
      [['session', { path: '/app', value: '', max_age: '0', expires: Time.at(0) }]]
    )
  end

  it 'treats the same name under another scope as another cookie' do
    cookies.delete :session, path: '/app'
    cookies.delete :session, path: '/admin'

    expect(intents(deleted_only: true).map { |_name, value| value[:path] }).to eq(['/app', '/admin'])
  end

  it 'yields nothing for an error response when the request granted a cookie only' do
    cookies[:session] = 'token'

    expect(intents(deleted_only: true)).to be_empty
  end

  describe '#revoked?' do
    it 'is false before the request writes a cookie' do
      expect(cookies.revoked?).to be false
    end

    it 'is true once a cookie is deleted, even when it is granted again' do
      cookies.delete :session, path: '/app'
      cookies[:session] = { value: 'new', path: '/app' }

      expect(cookies.revoked?).to be true
    end
  end
end
