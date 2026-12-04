# frozen_string_literal: true

module YardProvenance
  # Independent source evidence: enumerates definition sites, comment blocks
  # (including YARD @!method registration directives) and reference tokens
  # straight from the Ruby source, without going through YARD's merge logic.
  class SourceScanner
    Ref = Struct.new(:kind, :raw, :line, keyword_init: true)

    # Ripper.lex tokens have the shape [[lineno, column], type, token, state].
    def self.token_line(token)
      token[0].is_a?(Array) ? token[0][0] : token[0]
    end

    def self.token_type(token)
      token[0].is_a?(Array) ? token[1] : token[2]
    end

    def self.token_text(token)
      token[0].is_a?(Array) ? token[2] : token[3]
    end

    def scan_file(abs_path, rel_path)
      content = File.read(abs_path)
      lines = content.lines.map { |line| line.chomp }
      blocks = extract_blocks(lines)
      {
        'path' => rel_path,
        'abs_path' => abs_path,
        'sha256' => YardProvenance.sha256(content),
        'line_count' => lines.size,
        'lines' => lines,
        'definitions' => extract_definitions(content, lines),
        'blocks' => blocks
      }
    end

    private

    def extract_definitions(content, lines)
      definitions = []
      tokens = Ripper.lex(content)
      index = 0
      while index < tokens.size
        token = tokens[index]
        type = SourceScanner.token_type(token)
        text = SourceScanner.token_text(token)
        lineno = SourceScanner.token_line(token)
        if type == :on_kw && %w[class module def].include?(text)
          kind = text.to_sym
          name, name_end = read_def_name(tokens, index + 1, kind)
          source_range = kind == :def ? def_source_range(lines, lineno) : nil
          definitions << {
            'kind' => kind.to_s,
            'name' => name,
            'line' => lineno,
            'signature' => lines[lineno - 1].to_s.strip,
            'source_start_line' => source_range&.first,
            'source_end_line' => source_range&.last,
            'source_text' => source_range ? lines[source_range.first - 1...source_range.last].join("\n") : nil
          }
          index = name_end || index + 1
        end
        index += 1
      end
      definitions
    end

    # Returns [name, next_token_index] for the definition header.
    def read_def_name(tokens, start, kind)
      j = skip_spaces(tokens, start)
      if kind == :def
        if tokens[j] && SourceScanner.token_type(tokens[j]) == :on_kw &&
           SourceScanner.token_text(tokens[j]) == 'self'
          j = skip_spaces(tokens, j + 1)
          if tokens[j] && SourceScanner.token_type(tokens[j]) == :on_period
            j = skip_spaces(tokens, j + 1)
          end
        end
        token = tokens[j]
        if token && %i[on_ident on_const on_op].include?(SourceScanner.token_type(token))
          return [SourceScanner.token_text(token).to_s, j]
        end
        [nil, j]
      else
        parts = []
        while j < tokens.size
          token = tokens[j]
          token_type = SourceScanner.token_type(token)
          token_text = SourceScanner.token_text(token)
          break if %i[on_nl on_semicolon].include?(token_type)
          break if token_type == :on_op && ['<', '>', '='].include?(token_text)
          if token_type == :on_const
            parts << token_text
          elsif token_type == :on_op && token_text == '::'
            parts << '::'
          elsif token_type == :on_sp
            # skip whitespace
          else
            break
          end
          j += 1
        end
        [parts.join, j - 1]
      end
    end

    def skip_spaces(tokens, j)
      j += 1 while j < tokens.size && SourceScanner.token_type(tokens[j]) == :on_sp
      j
    end

    # Find the matching `end` for a def based on indentation.
    def def_source_range(lines, def_line)
      def_text = lines[def_line - 1].to_s
      indent = def_text[/\A(\s*)/, 1].length
      (def_line...lines.size).each do |idx|
        line = lines[idx].to_s
        next if line.strip.empty?
        if line =~ /\A#{' ' * indent}end\b/
          return [def_line, idx + 1]
        end
      end
      [def_line, def_line]
    end

    def extract_blocks(lines)
      blocks = []
      i = 0
      while i < lines.size
        unless YardProvenance.comment_line?(lines[i])
          i += 1
          next
        end
        start_index = i
        i += 1 while i < lines.size && YardProvenance.comment_line?(lines[i])
        end_index_exclusive = i # 0-based exclusive; last 1-based line == end_index_exclusive
        block_lines = lines[start_index...end_index_exclusive]
        start_line = start_index + 1
        text = block_lines.join("\n")

        directive = extract_directive(block_lines, start_line)
        attached = find_attached_code(lines, end_index_exclusive)
        refs = extract_refs(block_lines, start_line)

        blocks << {
          'start_line' => start_line,
          'end_line' => end_index_exclusive,
          'text' => text,
          'sha256' => YardProvenance.sha256(text),
          'directive' => directive,
          'attached_line' => attached&.first,
          'attached_text' => attached&.last,
          'refs' => refs
        }
      end
      blocks
    end

    def extract_directive(block_lines, start_line)
      block_lines.each_with_index do |line, idx|
        content = line.sub(/^\s*#\s?/, '').strip
        if (match = content.match(/\A@!method(?:\s+(.+?))?\z/))
          signature = match[1].to_s.strip
          name = signature[/\A([A-Za-z_]\w*[!?=]?)/, 1]
          next unless valid_directive_signature?(signature, name)
          return {
            'kind' => 'method',
            'tag' => '@!method',
            'name' => name,
            'signature' => "def #{signature.empty? ? name : signature}",
            'line' => start_line + idx
          }
        end
        if (match = content.match(/\A@!attribute(?:\s+\[?[rw]+\]?)?\s+(.+?)\z/))
          return {
            'kind' => 'attribute',
            'tag' => '@!attribute',
            'name' => match[1].split(/\s+/).first,
            'signature' => "attr_#{match[1]}",
            'line' => start_line + idx
          }
        end
      end
      nil
    end

    # A real @!method argument is a method signature: name plus optional
    # parenthesised parameters, with no free-form prose.
    def valid_directive_signature?(signature, name)
      return false if name.nil? || name.empty?
      return true if signature == name
      signature =~ /\A#{Regexp.escape(name)}\s*(\([^)]*\))?\z/
    end

    # Next non-blank line after the block; comment runs mean the block is
    # free-floating (e.g. the frozen-string comment) rather than attached.
    def find_attached_code(lines, after_index)
      j = after_index
      j += 1 while j < lines.size && lines[j].strip.empty?
      return nil if j >= lines.size || YardProvenance.comment_line?(lines[j])
      [j + 1, lines[j].strip]
    end

    def extract_refs(block_lines, start_line)
      refs = []
      block_lines.each_with_index do |line, idx|
        line_number = start_line + idx
        content = line.sub(/^\s*#\s?/, '').strip

        if (match = content.match(/\A@see\s+(\S+)/))
          raw = match[1].sub(/[),.;:]+$/, '')
          refs << Ref.new(kind: 'see_tag', raw: raw, line: line_number)
        end

        line.scan(/\{([^{}]*)\}/) do |inner|
          raw = inner[0].strip.split(/\s+/).first.to_s.sub(/[),.;:]+$/, '')
          refs << Ref.new(kind: 'inline_link', raw: raw, line: line_number) unless raw.empty?
        end

        if content.match?(/\A@(?:param|return|returns|raise|raises|yieldreturn|yieldparam|option)\b/)
          content.scan(/\[([^\]]+)\]/) do |types_blob|
            types_blob[0].split(/[,\s]+/).each do |type|
              next unless type =~ /\A[A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)*(?:<.*>)?\z/
              base = type.sub(/<.*>$/, '')
              refs << Ref.new(kind: 'type_reference', raw: base, line: line_number)
            end
          end
        end
      end
      refs.uniq { |ref| [ref.kind, ref.raw, ref.line] }.map do |ref|
        { 'kind' => ref.kind, 'raw' => ref.raw, 'line' => ref.line }
      end
    end
  end
end
