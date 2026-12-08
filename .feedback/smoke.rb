require 'sequel'
db=Sequel.sqlite; db.create_table(:items){ Integer :n }; db[:items].insert(n:12); raise 'bad baseline' unless db[:items].first[:n]==12; db.disconnect
puts "baseline OK"
