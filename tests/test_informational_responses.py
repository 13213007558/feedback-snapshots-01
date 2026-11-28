"""
Tests that validate that hyper-h2 correctly handles informational (1XX)
responses in its state machine.
"""
from __future__ import annotations

import pytest

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions


class TestReceivingInformationalResponses:
    """
    Tests for receiving informational responses.
    """

    example_request_headers = [
        (b":authority", b"example.com"),
        (b":path", b"/"),
        (b":scheme", b"https"),
        (b":method", b"GET"),
        (b"expect", b"100-continue"),
    ]
    example_informational_headers = [
        (b":status", b"100"),
        (b"server", b"fake-serv/0.1.0"),
    ]
    example_response_headers = [
        (b":status", b"200"),
        (b"server", b"fake-serv/0.1.0"),
    ]
    example_trailers = [
        (b"trailer", b"you-bet"),
    ]

    @pytest.mark.parametrize("end_stream", [True, False])
    def test_single_informational_response(self, frame_factory, end_stream) -> None:
        """
        When receiving a informational response, the appropriate event is
        signaled.
        """
        c = h2.connection.H2Connection()
        c.initiate_connection()
        c.send_headers(
            stream_id=1,
            headers=self.example_request_headers,
            end_stream=end_stream,
        )

        f = frame_factory.build_headers_frame(
            headers=self.example_informational_headers,
            stream_id=1,
        )
        events = c.receive_data(f.serialize())

        assert len(events) == 1
        event = events[0]

        assert isinstance(event, h2.events.InformationalResponseReceived)
        assert event.headers == self.example_informational_headers
        assert event.stream_id == 1

    @pytest.mark.parametrize("end_stream", [True, False])
    def test_receiving_multiple_header_blocks(self, frame_factory, end_stream) -> None:
        """
        At least three header blocks can be received: informational, headers,
        trailers.
        """
        c = h2.connection.H2Connection()
        c.initiate_connection()
        c.send_headers(
            stream_id=1,
            headers=self.example_request_headers,
            end_stream=end_stream,
        )

        f1 = frame_factory.build_headers_frame(
            headers=self.example_informational_headers,
            stream_id=1,
        )
        f2 = frame_factory.build_headers_frame(
            headers=self.example_response_headers,
            stream_id=1,
        )
        f3 = frame_factory.build_headers_frame(
            headers=self.example_trailers,
            stream_id=1,
            flags=["END_STREAM"],
        )
        events = c.receive_data(
            f1.serialize() + f2.serialize() + f3.serialize(),
        )

        assert len(events) == 4

        assert isinstance(events[0], h2.events.InformationalResponseReceived)
        assert events[0].headers == self.example_informational_headers
        assert events[0].stream_id == 1

        assert isinstance(events[1], h2.events.ResponseReceived)
        assert events[1].headers == self.example_response_headers
        assert events[1].stream_id == 1

        assert isinstance(events[2], h2.events.TrailersReceived)
        assert events[2].headers == self.example_trailers
        assert events[2].stream_id == 1

    @pytest.mark.parametrize("end_stream", [True, False])
    def test_receiving_multiple_informational_responses(self,
                                                        frame_factory,
                                                        end_stream) -> None:
        """
        More than one informational response is allowed.
        """
        c = h2.connection.H2Connection()
        c.initiate_connection()
        c.send_headers(
            stream_id=1,
            headers=self.example_request_headers,
            end_stream=end_stream,
        )

        f1 = frame_factory.build_headers_frame(
            headers=self.example_informational_headers,
            stream_id=1,
        )
        f2 = frame_factory.build_headers_frame(
            headers=[(":status", "101")],
            stream_id=1,
        )
        events = c.receive_data(f1.serialize() + f2.serialize())

        assert len(events) == 2

        assert isinstance(events[0], h2.events.InformationalResponseReceived)
        assert events[0].headers == self.example_informational_headers
        assert events[0].stream_id == 1

        assert isinstance(events[1], h2.events.InformationalResponseReceived)
        assert events[1].headers == [(b":status", b"101")]
        assert events[1].stream_id == 1

    @pytest.mark.parametrize("end_stream", [True, False])
    def test_receive_provisional_response_with_end_stream(self,
                                                          frame_factory,
                                                          end_stream) -> None:
        """
        Receiving provisional responses with END_STREAM set causes
        ProtocolErrors.
        """
        c = h2.connection.H2Connection()
        c.initiate_connection()
        c.send_headers(
            stream_id=1,
            headers=self.example_request_headers,
            end_stream=end_stream,
        )
        c.clear_outbound_data_buffer()

        f = frame_factory.build_headers_frame(
            headers=self.example_informational_headers,
            stream_id=1,
            flags=["END_STREAM"],
        )

        with pytest.raises(h2.exceptions.ProtocolError):
            c.receive_data(f.serialize())

        expected = frame_factory.build_goaway_frame(
            last_stream_id=0,
            error_code=1,
        )
        assert c.data_to_send() == expected.serialize()

    @pytest.mark.parametrize("end_stream", [True, False])
    def test_receiving_out_of_order_headers(self, frame_factory, end_stream) -> None:
        """
        When receiving a informational response after the actual response
        headers we consider it a ProtocolError and raise it.
        """
        c = h2.connection.H2Connection()
        c.initiate_connection()
        c.send_headers(
            stream_id=1,
            headers=self.example_request_headers,
            end_stream=end_stream,
        )

        f1 = frame_factory.build_headers_frame(
            headers=self.example_response_headers,
            stream_id=1,
        )
        f2 = frame_factory.build_headers_frame(
            headers=self.example_informational_headers,
            stream_id=1,
        )
        c.receive_data(f1.serialize())
        c.clear_outbound_data_buffer()

        with pytest.raises(h2.exceptions.ProtocolError):
            c.receive_data(f2.serialize())

        expected = frame_factory.build_goaway_frame(
            last_stream_id=0,
            error_code=1,
        )
        assert c.data_to_send() == expected.serialize()


class TestInformationalResponseBudget:
    """
    Tests for the per-stream budget on received informational (1XX)
    responses, configured with
    ``H2Configuration.max_inbound_informational_responses``.
    """

    example_request_headers = [
        (b":authority", b"example.com"),
        (b":path", b"/"),
        (b":scheme", b"https"),
        (b":method", b"GET"),
        (b"expect", b"100-continue"),
    ]
    example_high_frequency_headers = [
        (b":status", b"103"),
        (b"link", b"</style.css>; rel=preload"),
    ]
    example_low_frequency_headers = [
        (b":status", b"100"),
        (b"server", b"fake-serv/0.1.0"),
    ]
    example_response_headers = [
        (b":status", b"200"),
        (b"server", b"fake-serv/0.1.0"),
    ]

    def _client(self, budget) -> h2.connection.H2Connection:
        config = h2.config.H2Configuration(
            max_inbound_informational_responses=budget,
        )
        c = h2.connection.H2Connection(config=config)
        c.initiate_connection()
        for stream_id in (1, 3):
            c.send_headers(
                stream_id=stream_id,
                headers=self.example_request_headers,
                end_stream=True,
            )
        c.clear_outbound_data_buffer()
        return c

    def _headers_bytes(self, frame_factory, headers, stream_id, flags=()) -> bytes:
        f = frame_factory.build_headers_frame(
            headers=headers,
            stream_id=stream_id,
            flags=list(flags),
        )
        return f.serialize()

    def test_budget_exceeded_resets_only_that_stream(self, frame_factory) -> None:
        """
        Two in-memory streams receive legitimate informational responses at
        different frequencies. The stream that exceeds its budget is reset,
        the final response on the compliant stream is delivered untouched,
        and the connection remains usable.
        """
        budget = 3
        c = self._client(budget)

        # The high-frequency stream sends five interim responses: only the
        # first three fit the budget, the fourth trips it and the fifth
        # arrives on the stream we have just reset.
        stream1_events = c.receive_data(
            self._headers_bytes(
                frame_factory, self.example_high_frequency_headers, 1,
            ) * 5,
        )

        interim1 = [
            e for e in stream1_events
            if isinstance(e, h2.events.InformationalResponseReceived)
        ]
        resets = [
            e for e in stream1_events
            if isinstance(e, h2.events.StreamReset)
        ]
        assert len(interim1) == budget
        assert all(e.stream_id == 1 for e in interim1)
        assert len(resets) == 1
        assert resets[0].stream_id == 1
        assert resets[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
        assert resets[0].remote_reset is False

        # The peer is told to stop: the over-budget 1XX resets the stream,
        # and the late 1XX on the now-closed stream is a stream error.
        # Nothing here may escalate to a connection-level GOAWAY.
        expected = frame_factory.build_rst_stream_frame(
            stream_id=1,
            error_code=h2.errors.ErrorCodes.ENHANCE_YOUR_CALM,
        ).serialize()
        expected += frame_factory.build_rst_stream_frame(
            stream_id=1,
            error_code=h2.errors.ErrorCodes.STREAM_CLOSED,
        ).serialize()
        assert c.data_to_send() == expected

        # The low-frequency stream stays within budget: one interim
        # response, then the final response, which is delivered as-is.
        stream3_events = c.receive_data(
            self._headers_bytes(
                frame_factory, self.example_low_frequency_headers, 3,
            )
            + self._headers_bytes(
                frame_factory, self.example_response_headers, 3,
                flags=("END_STREAM",),
            ),
        )

        interim3 = [
            e for e in stream3_events
            if isinstance(e, h2.events.InformationalResponseReceived)
        ]
        finals = [
            e for e in stream3_events
            if isinstance(e, h2.events.ResponseReceived)
        ]
        ended = [
            e for e in stream3_events
            if isinstance(e, h2.events.StreamEnded)
        ]
        assert len(interim3) == 1
        assert interim3[0].stream_id == 3
        assert len(finals) == 1
        assert finals[0].stream_id == 3
        assert finals[0].headers == self.example_response_headers
        assert len(ended) == 1
        assert ended[0].stream_id == 3

        # The connection survives and can still carry new streams.
        assert c.state_machine.state is not h2.connection.ConnectionState.CLOSED
        c.send_headers(
            stream_id=5,
            headers=self.example_request_headers,
            end_stream=True,
        )
        assert c.data_to_send()

    def test_final_response_is_not_counted_against_budget(self, frame_factory) -> None:
        """
        The budget only counts 1XX responses: an in-budget interim response
        followed by a final response is delivered normally.
        """
        c = self._client(budget=1)

        events = c.receive_data(
            self._headers_bytes(
                frame_factory, self.example_high_frequency_headers, 1,
            )
            + self._headers_bytes(
                frame_factory, self.example_response_headers, 1,
                flags=("END_STREAM",),
            ),
        )

        assert [type(e) for e in events] == [
            h2.events.InformationalResponseReceived,
            h2.events.ResponseReceived,
            h2.events.StreamEnded,
        ]
        assert c.data_to_send() == b""

    def test_zero_budget_resets_on_first_informational_response(
        self, frame_factory,
    ) -> None:
        """
        A zero budget forbids interim responses outright, while a final
        response is still delivered.
        """
        c = self._client(budget=0)

        events = c.receive_data(
            self._headers_bytes(
                frame_factory, self.example_high_frequency_headers, 1,
            ),
        )

        assert len(events) == 1
        assert isinstance(events[0], h2.events.StreamReset)
        assert events[0].stream_id == 1
        assert events[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
        assert events[0].remote_reset is False
        assert c.state_machine.state is not h2.connection.ConnectionState.CLOSED

    def test_over_budget_1xx_with_priority_does_not_escalate(
        self, frame_factory,
    ) -> None:
        """
        An over-budget 1XX carried on a HEADERS frame with the PRIORITY flag
        still resets only that stream; the PRIORITY update is delivered and
        the connection stays up.
        """
        c = self._client(budget=1)

        c.receive_data(
            self._headers_bytes(
                frame_factory, self.example_high_frequency_headers, 1,
            ),
        )
        f = frame_factory.build_headers_frame(
            headers=self.example_high_frequency_headers,
            stream_id=1,
            flags=["PRIORITY"],
            weight=10,
        )
        events = c.receive_data(f.serialize())

        assert [type(e) for e in events] == [
            h2.events.StreamReset,
            h2.events.PriorityUpdated,
        ]
        assert events[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
        assert c.state_machine.state is not h2.connection.ConnectionState.CLOSED
        assert c.data_to_send() == frame_factory.build_rst_stream_frame(
            stream_id=1,
            error_code=h2.errors.ErrorCodes.ENHANCE_YOUR_CALM,
        ).serialize()

    def test_default_budget_is_unlimited(self, frame_factory) -> None:
        """
        Without an explicit budget, any number of informational responses
        is delivered, preserving the historical behaviour.
        """
        c = self._client(budget=None)

        events = c.receive_data(
            self._headers_bytes(
                frame_factory, self.example_high_frequency_headers, 1,
            ) * 10,
        )

        interim = [
            e for e in events
            if isinstance(e, h2.events.InformationalResponseReceived)
        ]
        assert len(interim) == 10
        assert not any(
            isinstance(e, h2.events.StreamReset) for e in events
        )
        assert c.data_to_send() == b""


class TestSendingInformationalResponses:
    """
    Tests for sending informational responses.
    """

    example_request_headers = [
        (":authority", "example.com"),
        (":path", "/"),
        (":scheme", "https"),
        (":method", "GET"),
        ("expect", "100-continue"),
    ]
    bytes_example_request_headers = [
        (b":authority", b"example.com"),
        (b":path", b"/"),
        (b":scheme", b"https"),
        (b":method", b"GET"),
        (b"expect", b"100-continue"),
    ]
    informational_headers = [
        (":status", "100"),
        ("server", "fake-serv/0.1.0"),
    ]
    bytes_informational_headers = [
        (b":status", b"100"),
        (b"server", b"fake-serv/0.1.0"),
    ]
    example_response_headers = [
        (b":status", b"200"),
        (b"server", b"fake-serv/0.1.0"),
    ]
    example_trailers = [
        (b"trailer", b"you-bet"),
    ]
    server_config = h2.config.H2Configuration(client_side=False)

    @pytest.mark.parametrize(
        "hdrs", [informational_headers, bytes_informational_headers],
    )
    @pytest.mark.parametrize(
        "request_headers", [example_request_headers, bytes_example_request_headers],
    )
    @pytest.mark.parametrize("end_stream", [True, False])
    def test_single_informational_response(self,
                                           frame_factory,
                                           hdrs,
                                           request_headers,
                                           end_stream) -> None:
        """
        When sending a informational response, the appropriate frames are
        emitted.
        """
        c = h2.connection.H2Connection(config=self.server_config)
        c.initiate_connection()
        c.receive_data(frame_factory.preamble())
        flags = ["END_STREAM"] if end_stream else []
        f = frame_factory.build_headers_frame(
            headers=request_headers,
            stream_id=1,
            flags=flags,
        )
        c.receive_data(f.serialize())
        c.clear_outbound_data_buffer()
        frame_factory.refresh_encoder()

        c.send_headers(
            stream_id=1,
            headers=hdrs,
        )

        f = frame_factory.build_headers_frame(
            headers=hdrs,
            stream_id=1,
        )
        assert c.data_to_send() == f.serialize()

    @pytest.mark.parametrize(
        "hdrs", [informational_headers, bytes_informational_headers],
    )
    @pytest.mark.parametrize(
        "request_headers", [example_request_headers, bytes_example_request_headers],
    )
    @pytest.mark.parametrize("end_stream", [True, False])
    def test_sending_multiple_header_blocks(self,
                                            frame_factory,
                                            hdrs,
                                            request_headers,
                                            end_stream) -> None:
        """
        At least three header blocks can be sent: informational, headers,
        trailers.
        """
        c = h2.connection.H2Connection(config=self.server_config)
        c.initiate_connection()
        c.receive_data(frame_factory.preamble())
        flags = ["END_STREAM"] if end_stream else []
        f = frame_factory.build_headers_frame(
            headers=request_headers,
            stream_id=1,
            flags=flags,
        )
        c.receive_data(f.serialize())
        c.clear_outbound_data_buffer()
        frame_factory.refresh_encoder()

        # Send the three header blocks.
        c.send_headers(
            stream_id=1,
            headers=hdrs,
        )
        c.send_headers(
            stream_id=1,
            headers=self.example_response_headers,
        )
        c.send_headers(
            stream_id=1,
            headers=self.example_trailers,
            end_stream=True,
        )

        # Check that we sent them properly.
        f1 = frame_factory.build_headers_frame(
            headers=hdrs,
            stream_id=1,
        )
        f2 = frame_factory.build_headers_frame(
            headers=self.example_response_headers,
            stream_id=1,
        )
        f3 = frame_factory.build_headers_frame(
            headers=self.example_trailers,
            stream_id=1,
            flags=["END_STREAM"],
        )
        assert (
            c.data_to_send() ==
            f1.serialize() + f2.serialize() + f3.serialize()
        )

    @pytest.mark.parametrize(
        "hdrs", [informational_headers, bytes_informational_headers],
    )
    @pytest.mark.parametrize(
        "request_headers", [example_request_headers, bytes_example_request_headers],
    )
    @pytest.mark.parametrize("end_stream", [True, False])
    def test_sending_multiple_informational_responses(self,
                                                      frame_factory,
                                                      hdrs,
                                                      request_headers,
                                                      end_stream) -> None:
        """
        More than one informational response is allowed.
        """
        c = h2.connection.H2Connection(config=self.server_config)
        c.initiate_connection()
        c.receive_data(frame_factory.preamble())
        flags = ["END_STREAM"] if end_stream else []
        f = frame_factory.build_headers_frame(
            headers=request_headers,
            stream_id=1,
            flags=flags,
        )
        c.receive_data(f.serialize())
        c.clear_outbound_data_buffer()
        frame_factory.refresh_encoder()

        # Send two informational responses.
        c.send_headers(
            stream_id=1,
            headers=hdrs,
        )
        c.send_headers(
            stream_id=1,
            headers=[(b":status", b"101")],
        )

        # Check we sent them both.
        f1 = frame_factory.build_headers_frame(
            headers=hdrs,
            stream_id=1,
        )
        f2 = frame_factory.build_headers_frame(
            headers=[(":status", "101")],
            stream_id=1,
        )
        assert c.data_to_send() == f1.serialize() + f2.serialize()

    @pytest.mark.parametrize(
        "hdrs", [informational_headers, bytes_informational_headers],
    )
    @pytest.mark.parametrize(
        "request_headers", [example_request_headers, bytes_example_request_headers],
    )
    @pytest.mark.parametrize("end_stream", [True, False])
    def test_send_provisional_response_with_end_stream(self,
                                                       frame_factory,
                                                       hdrs,
                                                       request_headers,
                                                       end_stream) -> None:
        """
        Sending provisional responses with END_STREAM set causes
        ProtocolErrors.
        """
        c = h2.connection.H2Connection(config=self.server_config)
        c.initiate_connection()
        c.receive_data(frame_factory.preamble())
        flags = ["END_STREAM"] if end_stream else []
        f = frame_factory.build_headers_frame(
            headers=request_headers,
            stream_id=1,
            flags=flags,
        )
        c.receive_data(f.serialize())

        with pytest.raises(h2.exceptions.ProtocolError):
            c.send_headers(
                stream_id=1,
                headers=hdrs,
                end_stream=True,
            )

    @pytest.mark.parametrize(
        "hdrs", [informational_headers, bytes_informational_headers],
    )
    @pytest.mark.parametrize(
        "request_headers", [example_request_headers, bytes_example_request_headers],
    )
    @pytest.mark.parametrize("end_stream", [True, False])
    def test_reject_sending_out_of_order_headers(self,
                                                 frame_factory,
                                                 hdrs,
                                                 request_headers,
                                                 end_stream) -> None:
        """
        When sending an informational response after the actual response
        headers we consider it a ProtocolError and raise it.
        """
        c = h2.connection.H2Connection(config=self.server_config)
        c.initiate_connection()
        c.receive_data(frame_factory.preamble())
        flags = ["END_STREAM"] if end_stream else []
        f = frame_factory.build_headers_frame(
            headers=request_headers,
            stream_id=1,
            flags=flags,
        )
        c.receive_data(f.serialize())

        c.send_headers(
            stream_id=1,
            headers=self.example_response_headers,
        )

        with pytest.raises(h2.exceptions.ProtocolError):
            c.send_headers(
                stream_id=1,
                headers=hdrs,
            )
