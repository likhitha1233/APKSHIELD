"""
WebSocket integration tests.
Test that status transitions are broadcast correctly.
"""

import pytest
from app.websocket_manager import manager


class TestWebSocketManager:
    """Test WebSocket connection manager."""
    
    @pytest.mark.asyncio
    async def test_connect_and_disconnect(self):
        """Test connecting and disconnecting a WebSocket."""
        job_id = "test-job-123"
        
        # Create a mock WebSocket
        class MockWebSocket:
            async def accept(self):
                self.accepted = True
            
            async def send_json(self, data):
                self.sent_data = data
        
        ws = MockWebSocket()
        
        # Connect
        await manager.connect(ws, job_id)
        assert ws.accepted is True
        assert job_id in manager.active_connections
        assert ws in manager.active_connections[job_id]
        
        # Disconnect
        manager.disconnect(ws, job_id)
        assert job_id not in manager.active_connections or ws not in manager.active_connections.get(job_id, [])
    
    @pytest.mark.asyncio
    async def test_broadcast_to_single_connection(self):
        """Test broadcasting to a single connection."""
        job_id = "test-job-456"
        message = {"status": "COMPLETED", "stage": "STAGE_6_REPORTING"}
        
        class MockWebSocket:
            def __init__(self):
                self.accepted = False
                self.sent_data = None
            
            async def accept(self):
                self.accepted = True
            
            async def send_json(self, data):
                self.sent_data = data
        
        ws = MockWebSocket()
        await manager.connect(ws, job_id)
        
        # Broadcast
        await manager.broadcast(job_id, message)
        
        # Verify message was sent
        assert ws.sent_data == message
        
        # Cleanup
        manager.disconnect(ws, job_id)
    
    @pytest.mark.asyncio
    async def test_broadcast_to_multiple_connections(self):
        """Test broadcasting to multiple connections for the same job."""
        job_id = "test-job-789"
        message = {"status": "STAGE_4_SANDBOX", "stage": "STAGE_4_SANDBOX"}
        
        class MockWebSocket:
            def __init__(self):
                self.accepted = False
                self.sent_data = None
            
            async def accept(self):
                self.accepted = True
            
            async def send_json(self, data):
                self.sent_data = data
        
        ws1 = MockWebSocket()
        ws2 = MockWebSocket()
        
        await manager.connect(ws1, job_id)
        await manager.connect(ws2, job_id)
        
        # Broadcast
        await manager.broadcast(job_id, message)
        
        # Verify both connections received the message
        assert ws1.sent_data == message
        assert ws2.sent_data == message
        
        # Cleanup
        manager.disconnect(ws1, job_id)
        manager.disconnect(ws2, job_id)
    
    @pytest.mark.asyncio
    async def test_broadcast_to_nonexistent_job(self):
        """Test broadcasting to a job with no connections."""
        job_id = "nonexistent-job"
        message = {"status": "TEST"}
        
        # Should not raise an error
        await manager.broadcast(job_id, message)
        
        # Verify no connections exist
        assert job_id not in manager.active_connections
    
    @pytest.mark.asyncio
    async def test_multiple_jobs(self):
        """Test that connections for different jobs are isolated."""
        job_id_1 = "job-1"
        job_id_2 = "job-2"
        message_1 = {"status": "COMPLETED", "job": job_id_1}
        message_2 = {"status": "FAILED", "job": job_id_2}
        
        class MockWebSocket:
            def __init__(self):
                self.accepted = False
                self.sent_data = None
            
            async def accept(self):
                self.accepted = True
            
            async def send_json(self, data):
                self.sent_data = data
        
        ws1 = MockWebSocket()
        ws2 = MockWebSocket()
        
        await manager.connect(ws1, job_id_1)
        await manager.connect(ws2, job_id_2)
        
        # Broadcast to job 1
        await manager.broadcast(job_id_1, message_1)
        assert ws1.sent_data == message_1
        assert ws2.sent_data is None  # Should not receive
        
        # Broadcast to job 2
        await manager.broadcast(job_id_2, message_2)
        assert ws1.sent_data == message_1  # Should not change
        assert ws2.sent_data == message_2
        
        # Cleanup
        manager.disconnect(ws1, job_id_1)
        manager.disconnect(ws2, job_id_2)
    
    @pytest.mark.asyncio
    async def test_connection_cleanup_on_disconnect(self):
        """Test that empty job connection lists are cleaned up."""
        job_id = "test-job-cleanup"
        
        class MockWebSocket:
            async def accept(self):
                self.accepted = True
            
            async def send_json(self, data):
                self.sent_data = data
        
        ws = MockWebSocket()
        await manager.connect(ws, job_id)
        assert job_id in manager.active_connections
        
        # Disconnect the only connection
        manager.disconnect(ws, job_id)
        
        # Job should be removed from active_connections
        assert job_id not in manager.active_connections


class TestWebSocketEndpoint:
    """Real WebSocket endpoint tests using TestClient and app.main."""

    def test_websocket_connect_registers_and_disconnects(self, client):
        from app.websocket_manager import manager

        job_id = "ws-endpoint-job"
        with client.websocket_connect(f"/ws/jobs/{job_id}") as ws:
            ws.send_text("ping")
            assert job_id in manager.active_connections
            assert len(manager.active_connections[job_id]) == 1
        assert job_id not in manager.active_connections

    def test_broadcast_delivers_status_message_to_real_websocket(self, client):
        from app.tasks import _broadcast

        job_id = "ws-broadcast-job"
        with client.websocket_connect(f"/ws/jobs/{job_id}") as ws:
            client.portal.call(_broadcast, job_id, "STAGE_4_SANDBOX", "STAGE_4_SANDBOX")
            message = ws.receive_json()
            assert message["status"] == "STAGE_4_SANDBOX"
            assert message["stage"] == "STAGE_4_SANDBOX"
            assert "timestamp" in message
