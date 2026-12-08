require 'zip'
b=Zip::OutputStream.write_buffer { |o| o.put_next_entry('demo'); o.write('data') }; b.rewind; Zip::InputStream.open(b){ |i| raise 'bad baseline' unless i.get_next_entry.name=='demo' && i.read=='data' }
puts "baseline OK"
