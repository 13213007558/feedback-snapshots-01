require 'zlib'; require 'stringio'
s=StringIO.new; g=Zlib::GzipWriter.new(s); g.write('baseline'); g.finish; s.rewind; raise 'bad baseline' unless Zlib::GzipReader.new(s).read=='baseline'
puts "baseline OK"
