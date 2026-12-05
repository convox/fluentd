require "openssl"
require "socket"
require "syslog_protocol"
require "uri"

module Fluent
  module Plugin
    class SyslogOutput < Fluent::Output
      Fluent::Plugin.register_output("syslog", self)

      config_param :url, :string, :default => nil

      config_param :facility, :string, :default => "user"
      config_param :severity, :string, :default => "debug"

      config_param :hostname_key, :string, :default => nil
      config_param :payload_key, :string, :default => "message"
      config_param :tag_key, :string, :default => nil
      config_param :tls_verify, :bool, :default => true

      RETRY_INTERVAL = 60
      TCP_PACKET_SIZE = 16384 + 1024

      def initialize
        super
      end

      def configure(conf)
        super

        raise Fluent::ConfigError.new("url required") if not conf["url"]

        @url = URI(conf["url"])
        @url.port ||= 514

        @facilty = conf["facility"]
        @severity = conf["severity"]
        @hostname_key = conf["hostname_key"]
        @payload_key = conf["payload_key"]
        @tag_key = conf["tag_key"]
      end

      def start
        super
      end

      def shutdown
        super
      end

      def format(tag, time, record)
        [tag, time, record].to_msgpack
      end

      def emit(tag, es, chain)
        chain.next

        es.each do |time, record|
          next if @paused_until && Fluent::Clock.now < @paused_until

          begin
            @sender ||= create_sender
            @sender.transmit(record[@payload_key].to_s.chomp, {
              facility: @facility,
              severity: @severity,
              hostname: record[@hostname_key] || Socket.gethostname,
              program: syslog_tag(@tag_key ? record[@tag_key] : tag),
            })
          rescue => e
            log.warn "syslog: failed to send record to #{@url}, dropping syslog output for #{RETRY_INTERVAL}s", error: e
            @sender.close rescue nil
            @sender = nil
            @paused_until = Fluent::Clock.now + RETRY_INTERVAL
          end
        end
      end

      def syslog_tag(value)
        value.to_s.gsub(/[^\x21-\x7E]/, "_")[0, 32]
      end

      def create_sender
        case @url.scheme
        when "tcp"
          RemoteSyslogSender::TcpSender.new(@url.host, @url.port, tcp_options)
        when "tcp+tls"
          RemoteSyslogSender::TcpSender.new(@url.host, @url.port, tcp_options.merge(tls_options))
        when "udp"
          RemoteSyslogSender::UdpSender.new(@url.host, @url.port, whinyerrors: true, program: "convox")
        else
          raise Fluent::ConfigError.new("unknown scheme: #{@url.scheme}")
        end
      end

      def tls_options
        return { tls: true, verify_mode: OpenSSL::SSL::VERIFY_NONE } unless @tls_verify

        store = OpenSSL::X509::Store.new
        store.set_default_paths
        { tls: true, verify_mode: OpenSSL::SSL::VERIFY_PEER, cert_store: store }
      end

      def tcp_options
        { whinyerrors: true, program: "convox", timeout: 5, timeout_exception: true, retry_limit: 1, connect_timeout: 5, connect_retry_limit: 0, packet_size: TCP_PACKET_SIZE }
      end
    end
  end
end

module RemoteSyslogSender
  class Sender
    # To suppress initialize warning
    class Packet < SyslogProtocol::Packet
      def initialize(*)
        super
        @time = nil
      end
    end

    attr_reader :socket
    attr_accessor :packet

    def initialize(remote_hostname, remote_port, options = {})
      @remote_hostname = remote_hostname
      @remote_port = remote_port
      @whinyerrors = options[:whinyerrors]
      @packet_size = options[:packet_size] || 1024

      @packet = Packet.new

      local_hostname = options[:hostname] || options[:local_hostname] || (Socket.gethostname rescue `hostname`.chomp)
      local_hostname = "localhost" if local_hostname.nil? || local_hostname.empty?
      @packet.hostname = local_hostname

      @packet.facility = options[:facility] || "user"
      @packet.severity = options[:severity] || "notice"
      @packet.tag = options[:tag] || options[:program] || "#{File.basename($0)}[#{$$}]"

      @socket = nil
    end

    def transmit(message, packet_options = nil)
      message.split(/\r?\n/).each do |line|
        begin
          next if line =~ /^\s*$/
          packet = @packet.dup
          if packet_options
            packet.tag = packet_options[:program] if packet_options[:program]
            packet.hostname = packet_options[:local_hostname] if packet_options[:local_hostname]
            %i(hostname facility severity tag).each do |key|
              packet.send("#{key}=", packet_options[key]) if packet_options[key]
            end
          end
          packet.content = line
          send_msg(packet.assemble(@packet_size))
        rescue
          if @whinyerrors
            raise
          else
            $stderr.puts "#{self.class} error: #{$!.class}: #{$!}\nOriginal message: #{line}"
          end
        end
      end
    end

    # Make this act a little bit like an `IO` object
    alias_method :write, :transmit

    def close
      @socket.close
    end

    private

    def send_msg(payload)
      raise NotImplementedError, "please override"
    end
  end

  class TcpSender < Sender
    class NonBlockingTimeout < StandardError; end

    def initialize(remote_hostname, remote_port, options = {})
      super
      @tls = options[:tls]
      @retry_limit = options[:retry_limit] || 3
      @retry_interval = options[:retry_interval] || 0.5
      @remote_hostname = remote_hostname
      @remote_port = remote_port
      @ssl_method = options[:ssl_method] || "TLSv1_2"
      @ca_file = options[:ca_file]
      @verify_mode = options[:verify_mode]
      @cert_store = options[:cert_store]
      @timeout = options[:timeout] || 600
      @connect_timeout = options[:connect_timeout]
      @connect_retry_limit = options[:connect_retry_limit] || 3
      @timeout_exception = !!options[:timeout_exception]
      @exponential_backoff = !!options[:exponential_backoff]

      @mutex = Mutex.new
      @tcp_socket = nil

      if [:SOL_SOCKET, :SO_KEEPALIVE, :IPPROTO_TCP, :TCP_KEEPIDLE].all? { |c| Socket.const_defined? c }
        @keep_alive = options[:keep_alive]
      end
      if Socket.const_defined?(:TCP_KEEPIDLE)
        @keep_alive_idle = options[:keep_alive_idle]
      end
      if Socket.const_defined?(:TCP_KEEPCNT)
        @keep_alive_cnt = options[:keep_alive_cnt]
      end
      if Socket.const_defined?(:TCP_KEEPINTVL)
        @keep_alive_intvl = options[:keep_alive_intvl]
      end
      connect
    end

    def close
      @socket.close if @socket
      @tcp_socket.close if @tcp_socket
    end

    private

    def connect
      connect_retry_count = 0
      connect_retry_interval = 1
      @mutex.synchronize do
        begin
          close

          @tcp_socket = TCPSocket.new(@remote_hostname, @remote_port, connect_timeout: @connect_timeout, resolv_timeout: @connect_timeout)
          @tcp_socket.timeout = @connect_timeout

          if @keep_alive
            @tcp_socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_KEEPALIVE, true)
            @tcp_socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_KEEPIDLE, @keep_alive_idle) if @keep_alive_idle
            @tcp_socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_KEEPCNT, @keep_alive_cnt) if @keep_alive_cnt
            @tcp_socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_KEEPINTVL, @keep_alive_intvl) if @keep_alive_intvl
          end
          if @tls
            require "openssl"
            context = OpenSSL::SSL::SSLContext.new
            context.min_version = OpenSSL::SSL::TLS1_2_VERSION
            context.ca_file = @ca_file if @ca_file
            context.verify_mode = @verify_mode if @verify_mode
            context.cert_store = @cert_store if @cert_store

            @socket = OpenSSL::SSL::SSLSocket.new(@tcp_socket, context)
            @socket.hostname = @remote_hostname unless @remote_hostname.match?(/\A[\d.]+\z|:/)
            @socket.connect
            @socket.post_connection_check(@remote_hostname) unless @verify_mode == OpenSSL::SSL::VERIFY_NONE
            # raise "verification error" if @socket.verify_result != OpenSSL::X509::V_OK
          else
            @socket = @tcp_socket
          end
        rescue
          if connect_retry_count < @connect_retry_limit
            sleep connect_retry_interval
            connect_retry_count += 1
            retry
          else
            raise
          end
        end
      end
    end

    def send_msg(payload)
      if @timeout && @timeout >= 0
        method = :write_nonblock
      else
        method = :write
      end

      retry_limit = @retry_limit.to_i
      retry_interval = @retry_interval.to_f
      retry_count = 0

      payload << "\n"
      payload.force_encoding(Encoding::ASCII_8BIT)
      payload_size = payload.bytesize

      until payload_size <= 0
        start = get_time
        begin
          result = @mutex.synchronize { @socket.__send__(method, payload) }
          payload_size -= result
          payload.slice!(0, result) if payload_size > 0
        rescue IO::WaitReadable
          timeout_wait = @timeout - (get_time - start)
          retry if IO.select([@socket], nil, nil, timeout_wait)

          raise NonBlockingTimeout if @timeout_exception
          break
        rescue IO::WaitWritable
          timeout_wait = @timeout - (get_time - start)
          retry if IO.select(nil, [@socket], nil, timeout_wait)

          raise NonBlockingTimeout if @timeout_exception
          break
        rescue
          if retry_count < retry_limit
            sleep retry_interval
            retry_count += 1
            retry_interval *= 2 if @exponential_backoff
            connect
            retry
          else
            raise
          end
        end
      end
    end

    POSIX_CLOCK = if defined?(Process::CLOCK_MONOTONIC_COARSE)
        Process::CLOCK_MONOTONIC_COARSE
      elsif defined?(Process::CLOCK_MONOTONIC)
        Process::CLOCK_MONOTONIC
      elsif defined?(Process::CLOCK_REALTIME_COARSE)
        Process::CLOCK_REALTIME_COARSE
      elsif defined?(Process::CLOCK_REALTIME)
        Process::CLOCK_REALTIME
      end

    def get_time
      if POSIX_CLOCK
        Process.clock_gettime(POSIX_CLOCK)
      else
        Time.now.to_f
      end
    end
  end

  class UdpSender < Sender
    def initialize(remote_hostname, remote_port, options = {})
      super
      @socket = UDPSocket.new
    end

    private

    def send_msg(payload)
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      if @resolved_at.nil? || now - @resolved_at > 60
        @addr = Addrinfo.getaddrinfo(@remote_hostname, @remote_port, :INET, :DGRAM).first
        @resolved_at = now
      end
      @socket.send(payload, 0, @addr)
    end
  end
end
