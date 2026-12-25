/*
 * This file is part of the Monero P2Pool <https://github.com/SChernykh/p2pool>
 * Copyright (c) 2021-2026 SChernykh <https://github.com/SChernykh>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include "common.h"
#include "p2p_server.h"
#include "p2pool.h"
#include "params.h"
#include "keccak.h"
#include "merkle.h"
#include "pow_hash.h"
#include "side_chain.h"
#include "pool_block.h"
#include "block_cache.h"
#include "json_rpc_request.h"
#include "json_parsers.h"
#include "block_template.h"
#include "p2pool_api.h"
#include "stratum_server.h"
#include "rapidjson_wrapper.h"
#include "merge_mining_client.h"
#include "i2p.h"

#include <openssl/curve25519.h>
#include <openssl/sha2.h>

#include <fstream>
#include <numeric>

LOG_CATEGORY(P2PServer)

static constexpr char saved_peer_list_file_name[] = "p2pool_peers.txt";
static constexpr char saved_onion_peer_list_file_name[] = "p2pool_onion_peers.txt";
static constexpr char saved_i2p_peer_list_file_name[] = "p2pool_i2p_peers.txt";
static const char* seed_nodes[] = { "seeds.p2pool.io", "main.p2poolpeers.net", "" };
static const char* seed_nodes_mini[] = { "seeds-mini.p2pool.io", "mini.p2poolpeers.net", "" };
static const char* seed_nodes_nano[] = { "seeds-nano.p2pool.io", "nano.p2poolpeers.net", ""};
static const char* seed_nodes_beta[] = { "seeds-beta.p2pool.io", "beta.p2poolpeers.net", ""};

static constexpr int DEFAULT_BACKLOG = 16;
static constexpr uint64_t DEFAULT_BAN_TIME = 600;
static constexpr uint64_t PEER_REQUEST_DELAY = 60;
static constexpr uint64_t MAX_PENDING_BLOCK_REQUESTS = 25;
static constexpr uint64_t MAX_PENDING_MONERO_BLOCK_BROADCASTS = 60;
static constexpr uint64_t MAX_PEER_LIST_SIZE = 5000;

namespace p2pool {

static constexpr hash seed_onion_nodes[] = {
	from_onion_v3_const("p2pseeds5qoenuuseyuqxhzzefzxpbhiq4z4h5hfbry5dxd5y2fwudyd.onion"),
	from_onion_v3_const("p2pseedtwyepi4crkf4akceen4twejcptnsbm6gjmzdfgxua57hiijid.onion")
};

static constexpr hash seed_i2p_nodes[] = {
	from_i2p_b32_const("p2pseeds2ggmpw62wdua6ll27awcndorshcg7nsbinc5xlhp6tqa.b32.i2p"),
	from_i2p_b32_const("p2pse3irgfuks5eazbcwkcijsv6u3qtffl6zudct4t4kn2sinotq.b32.i2p"),
	from_i2p_b32_const("h6jrh53yvlvzqqyy7abzjp2t4kidtheee7e7nfbynecroc7yvbjq.b32.i2p"),
	from_i2p_b32_const("p2pz7uiuhfijlj3pho6jx2t7fegnxouu34xjyiyhulvouux4knkq.b32.i2p")
};

P2PServer::P2PServer(p2pool* pool)
	: TCPServer(DEFAULT_BACKLOG, P2PClient::allocate, pool->params().m_socks5Proxy, pool->params().m_socks5ProxyType, pool->params().m_p2pProxyProtocol)
	, m_pool(pool)
	, m_cache(pool->params().m_blockCache ? new BlockCache(pool->params()) : nullptr)
	, m_cacheLoaded(false)
	, m_initialPeerList(pool->params().m_p2pPeerList)
	, m_cachedBlocks(nullptr)
	, m_rng(RandomDeviceSeed::instance)
	, m_block(new PoolBlock())
	, m_blockDeserializeBufCompact(false)
	, m_blockDeserializeBufAllowPruned(false)
	, m_timer{}
	, m_timerCounter(0)
	, m_timerInterval(2)
	, m_seenGoodPeers(false)
	, m_peerListLastSaved(0)
	, m_numOnionConnections(0)
	, m_numI2PConnections(0)
	, m_isI2P(pool->params().m_socks5ProxyType == Params::ProxyType::I2P)
	, m_lookForMissingBlocks(true)
	, m_fastestPeer(nullptr)
	, m_newP2PoolVersionDetected(false)
	, m_auxJobLastMessageTimestamp(0)
{
	m_callbackBuf.resize(P2P_BUF_SIZE);
	m_blockDeserializeBuf.reserve(MAX_BLOCK_SIZE_NEW);

	m_auxJobMessages.reserve(1024);
	m_MoneroBlockBroadcasts.reserve(1024);

	// Diffuse the initial state in case it has low quality
	m_rng.discard(10000);

	// Make sure peer IDs are not 0 and distinct
	for (size_t i = 0, n = array_size(m_peerId); i < n; ++i) {
		do {
			m_peerId[i] = m_rng();

			for (size_t j = 0; j < i; ++j) {
				if (m_peerId[i] == m_peerId[j]) {
					m_peerId[i] = 0;
					break;
				}
			}
		} while (!m_peerId[i]);
	}

	const Params& params = pool->params();

	set_max_outgoing_peers(params.m_maxOutgoingPeers);
	set_max_incoming_peers(params.m_maxIncomingPeers);
	set_max_incoming_peers_localhost(params.m_maxIncomingPeersLocalhost);

	uv_mutex_init_checked(&m_blockLock);
	uv_mutex_init_checked(&m_peerListLock);
	uv_mutex_init_checked(&m_peerListSaveLock);
	uv_mutex_init_checked(&m_broadcastLock);
	uv_rwlock_init_checked(&m_cachedBlocksLock);
	uv_mutex_init_checked(&m_connectToPeersLock);
	uv_mutex_init_checked(&m_showPeersLock);

	int err = uv_async_init(&m_loop, &m_broadcastAsync, on_broadcast);
	if (err) {
		LOGERR(1, "uv_async_init failed, error " << uv_err_name(err));
		PANIC_STOP();
	}
	m_broadcastAsync.data = this;
	m_broadcastQueue.reserve(2);

	err = uv_async_init(&m_loop, &m_connectToPeersAsync, on_connect_to_peers);
	if (err) {
		LOGERR(1, "uv_async_init failed, error " << uv_err_name(err));
		PANIC_STOP();
	}
	m_connectToPeersAsync.data = this;

	err = uv_async_init(&m_loop, &m_showPeersAsync, on_show_peers);
	if (err) {
		LOGERR(1, "uv_async_init failed, error " << uv_err_name(err));
		PANIC_STOP();
	}
	m_showPeersAsync.data = this;

#ifdef WITH_MERGE_MINING_DONATION
	uv_mutex_init_checked(&m_AuxJobBroadcastLock);

	err = uv_async_init(&m_loop, &m_AuxJobBroadcastAsync, on_aux_job_broadcast);
	if (err) {
		LOGERR(1, "uv_async_init failed, error " << uv_err_name(err));
		PANIC_STOP();
	}
	m_AuxJobBroadcastAsync.data = this;
#endif

	uv_mutex_init_checked(&m_MoneroBlockBroadcastsLock);
	uv_mutex_init_checked(&m_MoneroBlocksToBroadcastLock);

	err = uv_async_init(&m_loop, &m_MoneroBlocksToBroadcastAsync, on_monero_block_broadcast);
	if (err) {
		LOGERR(1, "uv_async_init failed, error " << uv_err_name(err));
		PANIC_STOP();
	}
	m_MoneroBlocksToBroadcastAsync.data = this;

	err = uv_timer_init(&m_loop, &m_timer);
	if (err) {
		LOGERR(1, "failed to create timer, error " << uv_err_name(err));
		PANIC_STOP();
	}

	if (m_cache) {
		WriteLock lock(m_cachedBlocksLock);
		m_cache->load_all(m_pool->side_chain(), *this);
		m_cacheLoaded = true;
	}

	m_timer.data = this;
	err = uv_timer_start(&m_timer, on_timer, 1000, m_timerInterval * 1000);
	if (err) {
		LOGERR(1, "failed to start timer, error " << uv_err_name(err));
		PANIC_STOP();
	}

	load_peer_list();
	start_listening(params.m_p2pAddresses, params.m_upnp);
}

P2PServer::~P2PServer()
{
	shutdown_tcp();

	uv_mutex_destroy(&m_blockLock);
	uv_mutex_destroy(&m_peerListLock);
	uv_mutex_destroy(&m_peerListSaveLock);
	uv_mutex_destroy(&m_broadcastLock);

	clear_cached_blocks();
	uv_rwlock_destroy(&m_cachedBlocksLock);

	uv_mutex_destroy(&m_connectToPeersLock);
	uv_mutex_destroy(&m_showPeersLock);

#ifdef WITH_MERGE_MINING_DONATION
	uv_mutex_destroy(&m_AuxJobBroadcastLock);
#endif

	uv_mutex_destroy(&m_MoneroBlockBroadcastsLock);
	uv_mutex_destroy(&m_MoneroBlocksToBroadcastLock);

	delete m_block;
	delete m_cache;

	for (const Broadcast* data : m_broadcastQueue) {
		delete data;
	}
}

void P2PServer::add_cached_block(const PoolBlock& block)
{
	if (m_cacheLoaded) {
		LOGERR(1, "add_cached_block can only be called on startup. Fix the code!");
		return;
	}

	if (!m_cachedBlocks) {
		m_cachedBlocks = new unordered_map<hash, PoolBlock*>();
	}

	if (m_cachedBlocks->find(block.m_sidechainId) == m_cachedBlocks->end()) {
		PoolBlock* new_block = new PoolBlock(block);
		m_cachedBlocks->insert({ new_block->m_sidechainId, new_block });
	}
}

void P2PServer::clear_cached_blocks()
{
	if (!m_cachedBlocks) {
		return;
	}

	WriteLock lock(m_cachedBlocksLock);

	// cppcheck-suppress identicalConditionAfterEarlyExit
	if (!m_cachedBlocks) {
		return;
	}

	for (const auto& it : *m_cachedBlocks) {
		delete it.second;
	}

	delete m_cachedBlocks;
	m_cachedBlocks = nullptr;
}

void P2PServer::store_in_cache(const PoolBlock& block)
{
	if (m_cache && block.m_verified && !block.m_invalid) {
		m_cache->store(block);
	}
}

void P2PServer::connect_to_peers_async(const char* peer_list)
{
	MutexLock lock(m_connectToPeersLock);

	if (!m_connectToPeersData.empty()) {
		m_connectToPeersData.append(1, ',');
	}
	m_connectToPeersData.append(peer_list);

	if (!uv_is_closing(reinterpret_cast<uv_handle_t*>(&m_connectToPeersAsync))) {
		uv_async_send(&m_connectToPeersAsync);
	}
}

void P2PServer::on_connect_to_peers(uv_async_t* handle)
{
	P2PServer* server = reinterpret_cast<P2PServer*>(handle->data);

	std::string peer_list;
	{
		MutexLock lock(server->m_connectToPeersLock);
		peer_list = std::move(server->m_connectToPeersData);
	}

	if (!peer_list.empty()) {
		server->connect_to_peers(peer_list);
	}
}

void P2PServer::connect_to_peers(const std::string& peer_list)
{
	parse_address_list(peer_list,
		[this](bool is_v6, const std::string& /*address*/, std::string ip, int port)
		{
			const Params& params = m_pool->params();

			if (!m_socks5Proxy.empty() &&
				(ip.find_first_not_of("0123456789.") != std::string::npos) &&     // not IPv4
				(ip.find_first_not_of("0123456789abcdef:") != std::string::npos)) // not IPv6
			{
				// Assume it's a domain name and use the proxy to resolve it
				if (!connect_to_peer(ip, port)) {
					LOGERR(5, "connect_to_peers: failed to connect to " << ip);
				}
			}
			else if (!params.m_noClearnetP2P && (!params.m_dns || resolve_host(ip, is_v6))) {
				if (!connect_to_peer(is_v6, ip.c_str(), port)) {
					LOGERR(5, "connect_to_peers: failed to connect to " << ip);
				}
			}
		});
}

void P2PServer::on_connect_failed(bool is_v6, const raw_ip& ip, int port)
{
	MutexLock lock(m_peerListLock);

	for (auto it = m_peerList.begin(); it != m_peerList.end(); ++it) {
		if ((it->m_isV6 == is_v6) && (it->m_port == port) && (it->m_addr == ip)) {
			++it->m_numFailedConnections;
			if (it->m_numFailedConnections >= 10) {
				m_peerList.erase(it);
			}
			return;
		}
	}
}

void P2PServer::update_peer_connections()
{
	check_event_loop_thread(__func__);

	const uint64_t cur_time = seconds_since_epoch();
	const uint64_t last_updated = m_pool->side_chain().last_updated();

	bool has_good_peers = false;
	m_fastestPeer = nullptr;

	uint64_t total_outgoing_p2pool = 0;
	uint64_t newer_version_p2pool = 0;

	unordered_set<raw_ip> connected_clients;
	unordered_set<std::string_view> connected_clients_domain;

	connected_clients.reserve(m_numConnections);

	if (!m_socks5Proxy.empty()) {
		connected_clients_domain.reserve(m_numConnections);
	}

	for (P2PClient* client = static_cast<P2PClient*>(m_connectedClientsList->m_next); client != m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
		const int timeout = client->m_handshakeComplete ? 300 : 10;
		if (client->m_lastAlive && (cur_time >= client->m_lastAlive + timeout)) {
			const uint64_t idle_time = static_cast<uint64_t>(cur_time - client->m_lastAlive);
			LOGWARN(5, "peer " << static_cast<char*>(client->m_addrString) << " has been idle for " << idle_time << " seconds, disconnecting");
			client->close();
			continue;
		}

		if (client->m_handshakeComplete && client->m_lastBroadcastTimestamp) {
			// - Side chain is at least 15 minutes newer (last_updated >= client->m_lastBroadcastTimestamp + 900)
			// - It's been at least 10 seconds since side chain updated (cur_time >= last_updated + 10)
			// - It's been at least 10 seconds since the last block request (peer is not syncing)
			// - Peer should have sent a broadcast by now
			if (last_updated && (cur_time >= std::max(last_updated, client->m_lastBlockrequestTimestamp) + 10) && (last_updated >= client->m_lastBroadcastTimestamp + 900)) {
				const uint64_t dt = last_updated - client->m_lastBroadcastTimestamp;
				LOGWARN(5, "peer " << static_cast<char*>(client->m_addrString) << " is not broadcasting blocks (last update " << dt << " seconds ago)");
				client->ban(DEFAULT_BAN_TIME);
				remove_peer_from_list(client);
				client->close();
				continue;
			}
		}

		if ((client->m_addressType == Client::AddressType::IPv4) || (client->m_addressType == Client::AddressType::IPv6)) {
			connected_clients.insert(client->m_addr);
		}
		else if (!m_socks5Proxy.empty() && (client->m_addressType == Client::AddressType::DomainName)) {
			const char* c = strchr(client->m_addrString, ':');
			if (c) {
				connected_clients_domain.emplace(client->m_addrString, c - client->m_addrString);
			}
			else {
				connected_clients_domain.emplace(client->m_addrString);
			}
		}

		if (client->is_good()) {
			has_good_peers = true;
			if ((client->m_pingTime >= 0) && (!m_fastestPeer || (m_fastestPeer->m_pingTime > client->m_pingTime))) {
				m_fastestPeer = client;
			}
			if ((client->m_SoftwareID == SoftwareID::P2Pool) && client->m_SoftwareVersion && !client->m_isIncoming) {
				++total_outgoing_p2pool;
				if (client->m_SoftwareVersion > P2POOL_VERSION) {
					++newer_version_p2pool;
				}
			}
		}
	}

	m_newP2PoolVersionDetected = newer_version_p2pool * 5 > total_outgoing_p2pool;

	std::vector<Peer> peer_list;
	{
		MutexLock lock(m_peerListLock);

		if ((m_timerCounter % 30) == 1) {
			// Update last seen time for currently connected peers
			for (Peer& p : m_peerList) {
				if (connected_clients.find(p.m_addr) != connected_clients.end()) {
					p.m_lastSeen = cur_time;
				}
			}

			// Remove all peers that weren't seen for more than 1 hour
			m_peerList.erase(std::remove_if(m_peerList.begin(), m_peerList.end(), [cur_time](const Peer& p) { return p.m_lastSeen + 3600 < cur_time; }), m_peerList.end());
		}

		peer_list = m_peerList;
	}

	uint32_t N = m_maxOutgoingPeers;

	// Special case: when we can't find p2pool peers, scan through monerod peers (try 25 peers at a time)
	if (has_good_peers) {
		m_seenGoodPeers = true;
	}
	else if (!m_peerListMonero.empty()) {
		LOGINFO(3, "Scanning monerod peers, " << m_peerListMonero.size() << " left");
		for (uint32_t i = 0; (i < 25) && !m_peerListMonero.empty(); ++i) {
			peer_list.push_back(m_peerListMonero.back());
			m_peerListMonero.pop_back();
		}
		N = static_cast<uint32_t>(peer_list.size());
	}

	uint32_t num_outgoing = m_numConnections - m_numIncomingConnections;

	// Try to have at least N/2 (or N if clearnet P2P is disabled) outgoing onion connections
	if (!m_socks5Proxy.empty() && (m_socks5ProxyType == Params::ProxyType::TOR)) {
		std::vector<hash> pubkeys = m_pool->side_chain().seen_onion_pubkeys();

		// Add seed nodes
		pubkeys.insert(pubkeys.end(), seed_onion_nodes, seed_onion_nodes + array_size(seed_onion_nodes));

		const uint32_t n = m_pool->params().m_noClearnetP2P ? N : (N / 2);

		for (uint32_t i = m_numOnionConnections; (i < n) && !pubkeys.empty();) {
			const uint64_t k = get_random64() % pubkeys.size();
			const std::string addr = to_onion_v3(pubkeys[k]);

			int port = DEFAULT_P2P_PORT_ONION;

			for (const hash& seed_onion : seed_onion_nodes) {
				if (pubkeys[k] == seed_onion) {
					const SideChain& s = m_pool->side_chain();

					port =
						(s.is_mini() ? DEFAULT_P2P_PORT_MINI :
						(s.is_nano() ? DEFAULT_P2P_PORT_NANO :
						(s.is_beta() ? DEFAULT_P2P_PORT_BETA : DEFAULT_P2P_PORT
					)));

					break;
				}
			}

			if ((connected_clients_domain.find(addr) == connected_clients_domain.end()) && connect_to_peer(addr, port)) {
				++i;
				++num_outgoing;
			}

			pubkeys[k] = pubkeys.back();
			pubkeys.pop_back();
		}
	}

	// Try to have at least N/2 (or N if clearnet P2P is disabled) outgoing I2P connections
	if (!m_socks5Proxy.empty() && (m_socks5ProxyType == Params::ProxyType::I2P)) {
		std::vector<hash> dest_hashes = m_pool->side_chain().seen_i2p_dest_hashes();

		// Add seed nodes
		dest_hashes.insert(dest_hashes.end(), seed_i2p_nodes, seed_i2p_nodes + array_size(seed_i2p_nodes));

		const uint32_t n = m_pool->params().m_noClearnetP2P ? N : (N / 2);

		for (uint32_t i = m_numI2PConnections; (i < n) && !dest_hashes.empty();) {
			const uint64_t k = get_random64() % dest_hashes.size();
			const std::string addr = to_i2p_b32(dest_hashes[k]);

			int port = DEFAULT_P2P_PORT_I2P;

			for (const hash& seed_i2p : seed_i2p_nodes) {
				if (dest_hashes[k] == seed_i2p) {
					const SideChain& s = m_pool->side_chain();

					port =
						(s.is_mini() ? DEFAULT_P2P_PORT_MINI :
						(s.is_nano() ? DEFAULT_P2P_PORT_NANO :
						(s.is_beta() ? DEFAULT_P2P_PORT_BETA : DEFAULT_P2P_PORT
					)));

					break;
				}
			}

			if ((connected_clients_domain.find(addr) == connected_clients_domain.end()) && connect_to_peer(addr, port)) {
				++i;
				++num_outgoing;
			}

			dest_hashes[k] = dest_hashes.back();
			dest_hashes.pop_back();
		}
	}

	// Try to have at least N outgoing connections (N defaults to 10, can be set via --out-peers command line parameter)
	if (!m_pool->params().m_noClearnetP2P) {
		while ((num_outgoing < N) && !peer_list.empty()) {
			const uint64_t k = get_random64() % peer_list.size();
			const Peer& peer = peer_list[k];

			if ((connected_clients.find(peer.m_addr) == connected_clients.end()) && connect_to_peer(peer.m_isV6, peer.m_addr, peer.m_port)) {
				++num_outgoing;
			}

			peer_list[k] = peer_list.back();
			peer_list.pop_back();
		}
	}

	if (!has_good_peers && ((m_timerCounter % 10) == 0) && (SideChain::network_type() == NetworkType::Mainnet)) {
		LOGERR(1, "no connections to other p2pool nodes, check your monerod/p2pool/network/firewall setup!!!");
		load_peer_list();
		if (m_peerListMonero.empty()) {
			load_monerod_peer_list();
		}
	}

	if (disconnected()) {
		StratumServer* stratum_server = m_pool->stratum_server();
		if (stratum_server) {
			stratum_server->drop_connections_async();
		}
	}
}

void P2PServer::update_peer_list()
{
	check_event_loop_thread(__func__);

	const uint64_t cur_time = seconds_since_epoch();
	for (P2PClient* client = static_cast<P2PClient*>(m_connectedClientsList->m_next); client != m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
		if (client->is_good() && (cur_time >= client->m_nextOutgoingPeerListRequest)) {
			send_peer_list_request(client, cur_time);
		}
	}
}

void P2PServer::send_peer_list_request(P2PClient* client, uint64_t cur_time)
{
	if (client->m_peerListPendingRequests > 0) {
		return;
	}

	// Send peer list requests at random intervals (60-120 seconds)
	client->m_nextOutgoingPeerListRequest = cur_time + (PEER_REQUEST_DELAY + (get_random64() % (PEER_REQUEST_DELAY + 1)));

	const bool result = send(client,
		[client](uint8_t* buf, size_t buf_size)
		{
			LOGINFO(6, "sending PEER_LIST_REQUEST to " << static_cast<char*>(client->m_addrString));

			if (buf_size < 1) {
				return 0;
			}

			*buf = static_cast<uint8_t>(MessageId::PEER_LIST_REQUEST);
			return 1;
		});

	if (result) {
		client->m_lastPeerListRequestTime = std::chrono::high_resolution_clock::now();
		++client->m_peerListPendingRequests;
	}
}

void P2PServer::save_peer_list_async()
{
	const uint64_t cur_time = seconds_since_epoch();
	if (cur_time < m_peerListLastSaved + 300) {
		return;
	}

	struct Work
	{
		uv_work_t req;
		P2PServer* server;
	};

	Work* work = new Work{};
	work->req.data = work;
	work->server = this;

	const int err = uv_queue_work(&m_loop, &work->req,
		[](uv_work_t* req)
		{
			BACKGROUND_JOB_START(P2PServer::save_peer_list_async);
			reinterpret_cast<Work*>(req->data)->server->save_peer_list();
		},
		[](uv_work_t* req, int /*status*/)
		{
			delete reinterpret_cast<Work*>(req->data);
			BACKGROUND_JOB_STOP(P2PServer::save_peer_list_async);
		});

	if (err) {
		LOGERR(1, "save_peer_list_async: uv_queue_work failed, error " << uv_err_name(err));
		delete work;
	}
}

void P2PServer::save_peer_list()
{
	// This can run both from libuv worker threads and from P2PServer event loop (when shutting down), so make sure it's serialized
	MutexLock save_lock(m_peerListSaveLock);

	const Params& params = m_pool->params();

	const std::string path = params.m_dataDir + saved_peer_list_file_name;

	std::ofstream f(path, std::ios::binary);

	if (!f.is_open()) {
		LOGERR(1, "failed to save peer list " << path << ": error " << errno);
		return;
	}

	std::vector<Peer> peer_list;
	{
		MutexLock lock(m_peerListLock);
		peer_list = m_peerList;
	}

	for (const Peer& p : peer_list) {
		const char* addr_str;
		char addr_str_buf[64];

		if (p.m_isV6) {
			in6_addr addr{};
			memcpy(addr.s6_addr, p.m_addr.data, sizeof(addr.s6_addr));
			addr_str = inet_ntop(AF_INET6, &addr, addr_str_buf, sizeof(addr_str_buf));
			if (addr_str) {
				f << '[' << addr_str << "]:" << p.m_port << '\n';
			}
		}
		else {
			in_addr addr{};
			memcpy(&addr.s_addr, p.m_addr.data + sizeof(raw_ip::ipv4_prefix), sizeof(addr.s_addr));
			addr_str = inet_ntop(AF_INET, &addr, addr_str_buf, sizeof(addr_str_buf));
			if (addr_str) {
				f << addr_str << ':' << p.m_port << '\n';
			}
		}
	}

	f.flush();
	f.close();

	LOGINFO(5, "peer list saved (" << peer_list.size() << " peers)");

	const SideChain& s = m_pool->side_chain();

	if (s.onion_pubkeys_count() > 0) {
		const std::string onion_path = params.m_dataDir + saved_onion_peer_list_file_name;

		f.open(onion_path, std::ios::binary);

		if (!f.is_open()) {
			LOGERR(1, "failed to save onion peer list " << onion_path << ": error " << errno);
		}
		else {
			const std::vector<hash> pubkeys = s.seen_onion_pubkeys();

			for (const hash& h : pubkeys) {
				f << to_onion_v3(h) << '\n';
			}

			f.flush();
			f.close();

			LOGINFO(5, "onion peer list saved (" << pubkeys.size() << " peers)");
		}
	}

	if (s.i2p_dest_hashes_count() > 0) {
		const std::string i2p_path = params.m_dataDir + saved_i2p_peer_list_file_name;

		f.open(i2p_path, std::ios::binary);

		if (!f.is_open()) {
			LOGERR(1, "failed to save I2P peer list " << i2p_path << ": error " << errno);
		}
		else {
			const std::vector<hash> dest_hashes = s.seen_i2p_dest_hashes();

			for (const hash& h : dest_hashes) {
				f << to_i2p_b32(h) << '\n';
			}

			f.flush();
			f.close();

			LOGINFO(5, "I2P peer list saved (" << dest_hashes.size() << " peers)");
		}
	}

	m_peerListLastSaved = seconds_since_epoch();
}

void P2PServer::load_peer_list()
{
	size_t old_size;
	{
		MutexLock lock(m_peerListLock);
		old_size = m_peerList.size();
	}

	std::string saved_list;

	// Load peers from seed nodes if we're on the default or mini sidechain
	auto load_from_seed_nodes = [&saved_list](const char** nodes, int p2p_port) {
		for (size_t i = 0; nodes[i][0]; ++i) {
			const char* cur_node = nodes[i];
			LOGINFO(4, "loading peers from " << cur_node);

			// Prefer DNS TXT records
			const bool has_txt = get_dns_txt_records(cur_node, [&saved_list, cur_node](const char* s, size_t n) {
				if (!saved_list.empty()) {
					saved_list += ',';
				}
				LOGINFO(4, "added " << log::const_buf(s, n) << " from " << cur_node);
				saved_list.append(s, n);
			});

			if (has_txt) {
				continue;
			}

			addrinfo hints{};
			hints.ai_family = AF_UNSPEC;
			hints.ai_socktype = SOCK_STREAM;
			hints.ai_flags = AI_ADDRCONFIG;

			addrinfo* result;
			int err = getaddrinfo(cur_node, nullptr, &hints, &result);
			if (err) {
				LOGWARN(4, "getaddrinfo failed for " << cur_node << ": " << gai_strerror(err) << ", retrying with IPv4 only");
				hints.ai_family = AF_INET;
				err = getaddrinfo(cur_node, nullptr, &hints, &result);
			}
			if (err == 0) {
				for (addrinfo* r = result; r != NULL; r = r->ai_next) {
					const char* addr_str;
					char addr_str_buf[64];

					char buf[128];
					buf[0] = '\0';

					log::Stream s(buf);

					if (r->ai_family == AF_INET6) {
						addr_str = inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(r->ai_addr)->sin6_addr, addr_str_buf, sizeof(addr_str_buf));
						if (addr_str) {
							s << '[' << addr_str << "]:" << p2p_port << '\0';
						}
					}
					else {
						addr_str = inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(r->ai_addr)->sin_addr, addr_str_buf, sizeof(addr_str_buf));
						if (addr_str) {
							s << addr_str << ':' << p2p_port << '\0';
						}
					}

					if (s.m_pos) {
						LOGINFO(4, "added " << static_cast<const char*>(buf) << " from " << cur_node);
						if (!saved_list.empty()) {
							saved_list += ',';
						}
						saved_list += buf;
					}
				}
				freeaddrinfo(result);
			}
			else {
				LOGWARN(3, "getaddrinfo failed for " << cur_node << ": " << gai_strerror(err));
			}
		}
	};

	SideChain& s = m_pool->side_chain();

	if (m_pool->params().m_dns) {
		if (s.is_default()) {
			load_from_seed_nodes(seed_nodes, DEFAULT_P2P_PORT);
		}
		else if (s.is_mini()) {
			load_from_seed_nodes(seed_nodes_mini, DEFAULT_P2P_PORT_MINI);
		}
		else if (s.is_nano()) {
			load_from_seed_nodes(seed_nodes_nano, DEFAULT_P2P_PORT_NANO);
		}
		else if (s.is_beta()) {
			load_from_seed_nodes(seed_nodes_beta, DEFAULT_P2P_PORT_BETA);
		}
	}

	// Finally load peers from p2pool_peers.txt and p2pool_onion_peers.txt
	std::vector<std::string> paths;
	paths.resize(Params::ProxyType::MAX);

	const Params& params = m_pool->params();

	paths[Params::ProxyType::PLAIN] = params.m_dataDir + saved_peer_list_file_name;

	if (!m_socks5Proxy.empty() && (m_socks5ProxyType == Params::ProxyType::TOR)) {
		paths[Params::ProxyType::TOR] = params.m_dataDir + saved_onion_peer_list_file_name;
	}

	if (!m_socks5Proxy.empty() && (m_socks5ProxyType == Params::ProxyType::I2P)) {
		paths[Params::ProxyType::I2P] = params.m_dataDir + saved_i2p_peer_list_file_name;
	}

	for (int i = Params::ProxyType::PLAIN; i < Params::ProxyType::MAX; ++i) {
		const std::string& path = paths[i];

		if (path.empty()) {
			continue;
		}

		std::ifstream f(path);

		if (f.is_open()) {
			std::string address;
			std::vector<hash> pubkeys;

			while (f.good()) {
				std::getline(f, address);

				if (!address.empty()) {
					if (i == Params::ProxyType::TOR) {
						const hash h = from_onion_v3(address);
						if (!h.empty()) {
							pubkeys.emplace_back(h);
						}
					}
					else if (i == Params::ProxyType::I2P) {
						const hash h = from_i2p_b32(address);
						if (!h.empty()) {
							pubkeys.emplace_back(h);
						}
					}
					else {
						if (!saved_list.empty()) {
							saved_list += ',';
						}
						saved_list += address;
					}
				}
			}
			f.close();

			if (i == Params::ProxyType::TOR) {
				s.add_onion_pubkeys(pubkeys);
			}
			else if (i == Params::ProxyType::I2P) {
				s.add_i2p_dest_hashes(pubkeys);
			}
		}
	}

	if (saved_list.empty()) {
		return;
	}

	MutexLock lock(m_peerListLock);

	parse_address_list(saved_list,
		[this](bool is_v6, const std::string& /*address*/, const std::string& ip, int port)
		{
			Peer p;
			if (!str_to_ip(is_v6, ip.c_str(), p.m_addr)) {
				return;
			}
			p.m_isV6 = is_v6;
			p.normalize();

			// Don't allow private IPs in peer lists
			if (is_private_address(is_v6, p.m_addr)) {
				return;
			}

			bool already_added = false;
			for (const Peer& peer : m_peerList) {
				if (peer.m_addr == p.m_addr) {
					already_added = true;
					break;
				}
			}

			p.m_port = port;
			p.m_numFailedConnections = 0;
			p.m_lastSeen = seconds_since_epoch();

			if (!already_added && (m_peerList.size() < MAX_PEER_LIST_SIZE) && !is_banned(p.m_isV6, p.m_addr)) {
				m_peerList.push_back(p);
			}
		});

	LOGINFO(4, "peer list loaded (" << (m_peerList.size() - old_size) << " peers)");
}

void P2PServer::load_monerod_peer_list()
{
	if (m_pool->params().m_noClearnetP2P) {
		return;
	}

	const Params::Host& host = m_pool->current_host();

	JSONRPCRequest::call(host.m_address, host.m_rpcPort, "/get_peer_list", host.m_rpcLogin, m_socks5Proxy, host.m_rpcSSL, host.m_rpcSSL_Fingerprint,
		[this](const JSONRPCRequest::CallbackData& data)
		{
#define ERR_STR "/get_peer_list RPC request returned invalid JSON "

			using namespace rapidjson;

			Document doc;
			if (doc.Parse(data.m_response.data(), data.m_response.size()).HasParseError()) {
				LOGWARN(4, ERR_STR "(parse error)");
				return;
			}

			if (!doc.IsObject()) {
				LOGWARN(4, ERR_STR "(not an object)");
				return;
			}

			if (!doc.HasMember("white_list")) {
				LOGWARN(4, ERR_STR "('white_list' not found)");
				return;
			}

			const auto& white_list = doc["white_list"];

			if (!white_list.IsArray()) {
				LOGWARN(4, ERR_STR "('white_list' is not an array)");
				return;
			}

#undef ERR_STR

			const SideChain& s = m_pool->side_chain();

			const int port =
				(s.is_mini() ? DEFAULT_P2P_PORT_MINI :
				(s.is_nano() ? DEFAULT_P2P_PORT_NANO :
				(s.is_beta() ? DEFAULT_P2P_PORT_BETA : DEFAULT_P2P_PORT
			)));

			const SizeType n = white_list.Size();

			m_peerListMonero.clear();
			m_peerListMonero.reserve(n);

			for (SizeType i = 0; i < n; ++i) {
				auto& v = white_list[i];
				const char* ip;
				uint64_t last_seen;
				if (!parseValue(v, "host", ip) || !parseValue(v, "last_seen", last_seen)) {
					continue;
				}

				Peer p;
				p.m_lastSeen = last_seen;
				p.m_isV6 = (strchr(ip, ':') != 0);

				if (!str_to_ip(p.m_isV6, ip, p.m_addr)) {
					continue;
				}

				p.m_port = port;
				p.m_numFailedConnections = 0;

				if (!is_banned(p.m_isV6, p.m_addr)) {
					m_peerListMonero.push_back(p);
				}
			}

			// Put recently active peers last in the list (it will be scanned backwards)
			std::sort(m_peerListMonero.begin(), m_peerListMonero.end(), [](const Peer& a, const Peer& b) { return a.m_lastSeen < b.m_lastSeen; });

			LOGINFO(4, "monerod peer list loaded (" << m_peerListMonero.size() << " peers)");
		},
		[](const JSONRPCRequest::CallbackData& data)
		{
			if (!data.m_error.empty()) {
				LOGWARN(4, "/get_peer_list RPC request failed: error " << data.m_error);
			}
		}, &m_loop);
}

void P2PServer::update_peer_in_list(bool is_v6, const raw_ip& ip, int port)
{
	// Don't allow private IPs in peer lists
	if (is_private_address(is_v6, ip)) {
		return;
	}

	const uint64_t cur_time = seconds_since_epoch();

	Peer peer{ is_v6, ip, port, 0, cur_time };
	peer.normalize();

	MutexLock lock(m_peerListLock);

	for (Peer& p : m_peerList) {
		if (p.m_addr == peer.m_addr) {
			p.m_port = port;
			p.m_numFailedConnections = 0;
			p.m_lastSeen = cur_time;
			return;
		}
	}

	if ((m_peerList.size() < MAX_PEER_LIST_SIZE) && !is_banned(peer.m_isV6, peer.m_addr) && !ip.is_localhost()) {
		m_peerList.push_back(peer);
	}
}

void P2PServer::remove_peer_from_list(const P2PClient* client)
{
	MutexLock lock(m_peerListLock);

	for (auto it = m_peerList.begin(); it != m_peerList.end(); ++it) {
		const Peer& p = *it;
		if ((p.m_isV6 == client->isV6()) && (p.m_port == client->m_listenPort) && (p.m_addr == client->m_addr)) {
			m_peerList.erase(it);
			return;
		}
	}
}

void P2PServer::remove_peer_from_list(const raw_ip& ip)
{
	MutexLock lock(m_peerListLock);

	for (auto it = m_peerList.begin(); it != m_peerList.end(); ++it) {
		const Peer& p = *it;
		if (p.m_addr == ip) {
			m_peerList.erase(it);
			return;
		}
	}
}

void P2PServer::Peer::normalize()
{
	if (m_isV6 && m_addr.is_ipv4_prefix()) {
		m_isV6 = false;
	}
	else if (!m_isV6) {
		// Fill in default bytes for IPv4 addresses
		memcpy(m_addr.data, raw_ip::ipv4_prefix, sizeof(raw_ip::ipv4_prefix));
	}
}

P2PServer::Broadcast::Broadcast(const PoolBlock& block, const PoolBlock* parent)
	: id(block.m_sidechainId)
	, received_timestamp(block.m_receivedTimestamp)
{
	const bool is_carrot = (block.m_majorVersion >= HARDFORK_VERSION_CARROT);

	Broadcast* data = this;

	PoolBlock::MainchainLayout layout;

	const std::vector<uint8_t> mainchain_data = block.serialize_mainchain_data(&layout);
	const std::vector<uint8_t> sidechain_data = block.serialize_sidechain_data();

	data->blob.reserve(mainchain_data.size() + sidechain_data.size());
	data->blob = mainchain_data;
	data->blob.insert(data->blob.end(), sidechain_data.begin(), sidechain_data.end());

	data->pruned_blob.reserve(
		mainchain_data.size() + sidechain_data.size() + 64 -
		(layout.outputs_blob_size + (is_carrot ? layout.pubkeys_blob_size : 0))
	);

	data->pruned_blob.assign(mainchain_data.begin(), mainchain_data.begin() + layout.outputs_offset);

	// 0 outputs in the pruned blob
	data->pruned_blob.push_back(0);

	uint64_t total_reward;

	if (block.m_majorVersion >= HARDFORK_VERSION_CARROT) {
		total_reward = std::accumulate(block.m_carrotOutputs.begin(), block.m_carrotOutputs.end(), 0ULL, [](uint64_t a, const auto& b) { return a + b.amount; });
	}
	else {
		total_reward = std::accumulate(block.m_outputAmounts.begin(), block.m_outputAmounts.end(), 0ULL, [](uint64_t a, uint64_t b) { return a + b; });
	}

	writeVarint(total_reward, data->pruned_blob);
	writeVarint(layout.outputs_blob_size, data->pruned_blob);

	data->pruned_blob.insert(data->pruned_blob.end(), block.m_sidechainId.h, block.m_sidechainId.h + HASH_SIZE);

	if (is_carrot) {
		data->pruned_blob.insert(
			data->pruned_blob.end(),
			mainchain_data.begin() + layout.outputs_offset + layout.outputs_blob_size,
			mainchain_data.begin() + layout.pubkeys_offset
		);

		writeVarint(layout.pubkeys_blob_size, data->pruned_blob);

		data->pruned_blob.insert(
			data->pruned_blob.end(),
			mainchain_data.begin() + layout.pubkeys_offset + layout.pubkeys_blob_size,
			mainchain_data.end()
		);
	}
	else {
		data->pruned_blob.insert(
			data->pruned_blob.end(),
			mainchain_data.begin() + layout.outputs_offset + layout.outputs_blob_size,
			mainchain_data.end()
		);
	}

	const size_t N = block.m_transactions.size();

	if ((N > 0) && parent && (parent->m_transactions.size() > 0)) {
		const uint32_t tx_list_size = static_cast<uint32_t>(N * HASH_SIZE);
		const uint32_t fcmp_pp_size = (block.m_majorVersion >= HARDFORK_VERSION_FCMP_PP) ? (1 + HASH_SIZE) : 0;

		unordered_map<hash, size_t> parent_transactions;
		parent_transactions.reserve(parent->m_transactions.size());

		for (size_t i = 0; i < parent->m_transactions.size(); ++i) {
			parent_transactions.emplace(parent->m_transactions[i], i + 1);
		}

		// Reserve 1 additional byte per transaction to be ready for the worst case (all transactions are different in the parent block)
		data->compact_blob.reserve(data->pruned_blob.capacity() + N);
		data->compact_unpruned_blob.reserve(data->blob.capacity() + N);

		// Copy pruned_blob and mainchain_data without the transaction list
		data->compact_blob.assign(data->pruned_blob.begin(), data->pruned_blob.end() - tx_list_size - fcmp_pp_size);
		data->compact_unpruned_blob.assign(mainchain_data.begin(), mainchain_data.end() - tx_list_size - fcmp_pp_size);

		std::vector<uint8_t> compact_transactions;
		compact_transactions.reserve(tx_list_size + N);

		// Process transaction hashes one by one
		size_t num_found = 0;
		for (size_t i = 0; i < N; ++i) {
			const hash& tx = block.m_transactions[i];
			auto it = parent_transactions.find(tx);
			if (it != parent_transactions.end()) {
				writeVarint(it->second, compact_transactions);
				++num_found;
			}
			else {
				compact_transactions.push_back(0);
				compact_transactions.insert(compact_transactions.end(), tx.h, tx.h + HASH_SIZE);
			}
		}
		LOGINFO(6, "compact blob: " << num_found << '/' << N << " transactions were found in the parent block");

		data->compact_blob.insert(data->compact_blob.end(), compact_transactions.begin(), compact_transactions.end());

		if (block.m_majorVersion >= HARDFORK_VERSION_FCMP_PP) {
			data->compact_blob.push_back(block.m_fcmp_pp_n_tree_layers);
			data->compact_blob.insert(data->compact_blob.end(), block.m_fcmp_pp_tree_root.h, block.m_fcmp_pp_tree_root.h + HASH_SIZE);
		}

		data->compact_blob.insert(data->compact_blob.end(), sidechain_data.begin(), sidechain_data.end());

		data->compact_unpruned_blob.insert(data->compact_unpruned_blob.end(), compact_transactions.begin(), compact_transactions.end());

		if (block.m_majorVersion >= HARDFORK_VERSION_FCMP_PP) {
			data->compact_unpruned_blob.push_back(block.m_fcmp_pp_n_tree_layers);
			data->compact_unpruned_blob.insert(data->compact_unpruned_blob.end(), block.m_fcmp_pp_tree_root.h, block.m_fcmp_pp_tree_root.h + HASH_SIZE);
		}

		data->compact_unpruned_blob.insert(data->compact_unpruned_blob.end(), sidechain_data.begin(), sidechain_data.end());
	}

	data->pruned_blob.insert(data->pruned_blob.end(), sidechain_data.begin(), sidechain_data.end());

	data->parent_hash = block.m_parent;
	data->uncle_hashes = block.m_uncles;
}

void P2PServer::broadcast(const PoolBlock& block, const PoolBlock* parent)
{
	// Don't broadcast blocks when shutting down
	if (m_finished.load()) {
		return;
	}

	MinerData miner_data = m_pool->miner_data();

	if (block.m_txinGenHeight + 2 < miner_data.height) {
		LOGWARN(3, "Trying to broadcast a stale block " << block.m_sidechainId << " (mainchain height " << block.m_txinGenHeight << ", current height is " << miner_data.height << ')');
		return;
	}

	if (block.m_txinGenHeight > miner_data.height + 2) {
		LOGWARN(3, "Trying to broadcast a block " << block.m_sidechainId << " ahead on mainchain (mainchain height " << block.m_txinGenHeight << ", current height is " << miner_data.height << ')');
		return;
	}

	Broadcast* data = new Broadcast(block, parent);

	LOGINFO(5, "Broadcasting block " << block.m_sidechainId << " (height " << block.m_sidechainHeight << "): " <<
		data->compact_blob.size() << '/' <<
		data->compact_unpruned_blob.size() << '/' <<
		data->pruned_blob.size() << '/' <<
		data->blob.size() <<
		" bytes (compact/compact unpruned/pruned/full)");

	MutexLock lock(m_broadcastLock);

	if (uv_is_closing(reinterpret_cast<uv_handle_t*>(&m_broadcastAsync))) {
		delete data;
		return;
	}

	m_broadcastQueue.push_back(data);

	const int err = uv_async_send(&m_broadcastAsync);
	if (err) {
		LOGERR(1, "uv_async_send failed, error " << uv_err_name(err));

		m_broadcastQueue.pop_back();
		delete data;
	}
}

void P2PServer::on_broadcast()
{
	check_event_loop_thread(__func__);

	std::vector<Broadcast*> broadcast_queue;
	broadcast_queue.reserve(2);

	{
		MutexLock lock(m_broadcastLock);
		broadcast_queue = m_broadcastQueue;
		m_broadcastQueue.clear();
	}

	if (broadcast_queue.empty()) {
		return;
	}

	if (pool_block_debug()) {
		for (Broadcast* data : broadcast_queue) {
			if (!data->compact_blob.empty()) {
				PoolBlock check;
				const int result = check.deserialize(data->compact_blob.data(), data->compact_blob.size(), m_pool->side_chain(), true, true);
				if (result != 0) {
					LOGERR(1, "compact blob broadcast is broken, error " << result);
				}
			}
			if (!data->compact_unpruned_blob.empty()) {
				PoolBlock check;
				const int result = check.deserialize(data->compact_unpruned_blob.data(), data->compact_unpruned_blob.size(), m_pool->side_chain(), true, false);
				if (result != 0) {
					LOGERR(1, "compact unpruned blob broadcast is broken, error " << result);
				}
			}
			{
				PoolBlock check;
				const int result = check.deserialize(data->pruned_blob.data(), data->pruned_blob.size(), m_pool->side_chain(), false, true);
				if (result != 0) {
					LOGERR(1, "pruned blob broadcast is broken, error " << result);
				}
			}
			{
				PoolBlock check;
				const int result = check.deserialize(data->blob.data(), data->blob.size(), m_pool->side_chain(), false, false);
				if (result != 0) {
					LOGERR(1, "full blob broadcast is broken, error " << result);
				}
			}
		}
	}

	for (P2PClient* client = static_cast<P2PClient*>(m_connectedClientsList->m_next); client != m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
		if (!client->is_good()) {
			continue;
		}

		for (Broadcast* data : broadcast_queue) {
			const bool result = send(client, [client, data](uint8_t* buf, size_t buf_size) -> size_t
			{
				uint8_t* p = buf;

				const hash* a = client->m_broadcastedHashes;
				const hash* b = client->m_broadcastedHashes + array_size(&P2PClient::m_broadcastedHashes);

				// If this peer already broadcasted this block to us, we don't need to broadcast it back, we just need to notify the peer
				if ((client->m_protocolVersion >= PROTOCOL_VERSION_1_2) && (std::find(a, b, data->id) != b)) {
					LOGINFO(6, "sending BLOCK_NOTIFY to " << log::Gray() << static_cast<char*>(client->m_addrString));

					if (buf_size < 1 + HASH_SIZE) {
						return 0;
					}

					*(p++) = static_cast<uint8_t>(MessageId::BLOCK_NOTIFY);

					memcpy(p, data->id.h, HASH_SIZE);
					p += HASH_SIZE;

					return p - buf;
				}

				bool has_parent = std::find(a, b, data->parent_hash) != b;
				bool has_uncles = true;

				for (const hash& id : data->uncle_hashes) {
					if (std::find(a, b, id) == b) {
						has_uncles = false;
						break;
					}
				}

				Broadcast::Type what;

				size_t cur_broadcast_size;

				if (has_parent && has_uncles) {
					what = Broadcast::PRUNED;
					cur_broadcast_size = data->pruned_blob.size();
				}
				else {
					what = Broadcast::FULL;
					cur_broadcast_size = data->blob.size();
				}

				if (has_parent && (client->m_protocolVersion >= PROTOCOL_VERSION_1_1)) {
					if (has_uncles && !data->compact_blob.empty() && (data->compact_blob.size() < cur_broadcast_size)) {
						what = Broadcast::COMPACT;
						cur_broadcast_size = data->compact_blob.size();
					}

					if (!data->compact_unpruned_blob.empty() && (data->compact_unpruned_blob.size() < cur_broadcast_size)) {
						what = Broadcast::COMPACT_UNPRUNED;
						cur_broadcast_size = data->compact_unpruned_blob.size();
					}
				}

				static constexpr char broadcast_names[4][19] = {
					"(full)            ",
					"(pruned)          ",
					"(compact)         ",
					"(compact unpruned)"
				};

				LOGINFO((what == Broadcast::FULL) ? 5 : 6, "sending BLOCK_BROADCAST " << broadcast_names[static_cast<int>(what)] << " to " << log::Gray() << static_cast<char*>(client->m_addrString));

				const std::vector<uint8_t>& blob =
					(what == Broadcast::PRUNED)           ? data->pruned_blob :
					(what == Broadcast::COMPACT)          ? data->compact_blob :
					(what == Broadcast::COMPACT_UNPRUNED) ? data->compact_unpruned_blob :
					                                     data->blob;

				const uint32_t len = static_cast<uint32_t>(blob.size());
				if (buf_size < 1 + sizeof(uint32_t) + len) {
					return 0;
				}

				*(p++) = static_cast<uint8_t>((what >= Broadcast::COMPACT) ? MessageId::BLOCK_BROADCAST_COMPACT : MessageId::BLOCK_BROADCAST);

				memcpy(p, &len, sizeof(uint32_t));
				p += sizeof(uint32_t);

				if (len) {
					memcpy(p, blob.data(), len);
					p += len;
				}

				return p - buf;
			});
			if (!result) {
				LOGWARN(5, "failed to broadcast a block to " << static_cast<char*>(client->m_addrString) << ", disconnecting");
				client->close();
				break;
			}
		}
	}

	for (const Broadcast* data : broadcast_queue) {
		const double t = static_cast<double>(microseconds_since_epoch() - data->received_timestamp) * 1e-3;
		LOGINFO(5, "Block " << data->id << " took " << t << " ms to process and relay to other peers");
		delete data;
	}
}

uint64_t P2PServer::get_random64()
{
	check_event_loop_thread(__func__);
	return m_rng();
}

void P2PServer::print_status()
{
	const uint64_t onion_list_size = m_pool->side_chain().onion_pubkeys_count();
	const uint64_t i2p_list_size = m_pool->side_chain().i2p_dest_hashes_count();

	MutexLock lock(m_peerListLock);

	LOGINFO(0, "status" <<
		"\nConnections     = " << m_numConnections.load() <<
		" (" << m_numIncomingConnections.load() <<
		" incoming, " << m_numOnionConnections.load() << " onion, " << m_numI2PConnections.load() << " I2P)" <<
		"\nPeer list size  = " << m_peerList.size() <<
		"\nOnion list size = " << onion_list_size <<
		"\nI2P list size   = " << i2p_list_size <<
		"\nUptime          = " << log::Duration(seconds_since_epoch() - m_pool->start_time())
	);
}

void P2PServer::show_peers_async()
{
	MutexLock lock(m_showPeersLock);

	if (!uv_is_closing(reinterpret_cast<uv_handle_t*>(&m_showPeersAsync))) {
		uv_async_send(&m_showPeersAsync);
	}
}

void P2PServer::show_peers() const
{
	check_event_loop_thread(__func__);

	const uint64_t cur_time = seconds_since_epoch();
	size_t n = 0;

	for (P2PClient* client = static_cast<P2PClient*>(m_connectedClientsList->m_next); client != m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
		if (client->m_listenPort >= 0) {
			char buf[32] = {};
			if (client->m_SoftwareVersion) {
				log::Stream s(buf);
				s << P2PClient::SoftwareDisplayName(client->m_SoftwareID, client->m_SoftwareVersion);

				// Show protocol version in peer list
				switch (client->m_protocolVersion) {
					case PROTOCOL_VERSION_1_0: s << " p1.0"; break;
					case PROTOCOL_VERSION_1_1: s << " p1.1"; break;
					case PROTOCOL_VERSION_1_2: s << " p1.2"; break;
					case PROTOCOL_VERSION_1_3: s << " p1.3"; break;
					case PROTOCOL_VERSION_1_4: s << " p1.4"; break;
					default: s << " p?"; break;
				}
			}
			LOGINFO(0, (client->m_isIncoming ? "I\t" : "O\t")
				<< log::pad_right(log::Duration(cur_time - client->m_connectedTime), 16) << '\t'
				<< log::pad_right(client->m_pingTime, 4) << " ms\t\t"
				<< log::pad_right(static_cast<const char*>(buf), 20) << '\t'
				<< log::pad_right(client->m_broadcastMaxHeight, 10) << '\t'
				<< static_cast<char*>(client->m_addrString));
			++n;
		}
	}

	LOGINFO(0, "Total: " << n << " peers");
}

int P2PServer::external_listen_port() const
{
	const Params& params = m_pool->params();
	return params.m_p2pExternalPort ? params.m_p2pExternalPort : m_listenPort;
}

int P2PServer::deserialize_block(const uint8_t* buf, uint32_t size, bool compact, bool allow_pruned, uint64_t received_timestamp)
{
	int result;

	if ((m_blockDeserializeBuf.size() == size) &&
		(m_blockDeserializeBufCompact == compact) &&
		(m_blockDeserializeBufAllowPruned == allow_pruned) &&
		(memcmp(m_blockDeserializeBuf.data(), buf, size) == 0)) {
		m_block->reset_offchain_data();
		result = 0;
	}
	else {
		result = m_block->deserialize(buf, size, m_pool->side_chain(), compact, allow_pruned);

		// Cache only successfully deserialized blocks
		if (result == 0) {
			m_blockDeserializeBuf.assign(buf, buf + size);
			m_blockDeserializeBufCompact = compact;
			m_blockDeserializeBufAllowPruned = allow_pruned;
		}
		else {
			m_blockDeserializeBuf.clear();
		}

		m_lookForMissingBlocks = true;
	}

	m_block->m_receivedTimestamp = received_timestamp;
	return result;
}

const PoolBlock* P2PServer::find_block(const hash& id) const
{
	return m_pool->side_chain().find_block(id);
}

const char* P2PServer::get_log_category() const
{
	return log_category_prefix;
}

void P2PServer::on_timer()
{
	if (m_pool->stopped()) {
		return;
	}

	const uint64_t t = ++m_timerCounter;

	if ((t == 1) && !m_initialPeerList.empty()) {
		connect_to_peers(m_initialPeerList);
		m_initialPeerList.clear();
		return;
	}

	flush_cache();
	download_missing_blocks();
	update_peer_list();
	save_peer_list_async();
	update_peer_connections();
	check_host();
	check_block_template();
	check_for_updates();
	api_update_local_stats();
	clean_aux_job_messages();
	clean_monero_block_broadcasts();
	clean_broadcast_throttle_data();

	if ((t % 30) == 3) {
		SideChain& s = m_pool->side_chain();

		s.cleanup_incoming_blocks();

		if (s.chainTip() && (seconds_since_epoch() >= s.last_updated() + s.block_time() * 30)) {
			LOGWARN(1, "Sidechain seems to be stuck and/or out of sync");
		}
	}
}

void P2PServer::flush_cache()
{
	if (!m_cache || ((m_timerCounter % 30) != 2)) {
		return;
	}

	struct Work
	{
		uv_work_t req;
		BlockCache* cache;
	};

	Work* work = new Work{};
	work->req.data = work;
	work->cache = m_cache;

	const int err = uv_queue_work(&m_loop, &work->req,
		[](uv_work_t* req)
		{
			BACKGROUND_JOB_START(P2PServer::flush_cache);
			reinterpret_cast<Work*>(req->data)->cache->flush();
		},
		[](uv_work_t* req, int)
		{
			delete reinterpret_cast<Work*>(req->data);
			BACKGROUND_JOB_STOP(P2PServer::flush_cache);
		});

	if (err) {
		LOGERR(1, "flush_cache: uv_queue_work failed, error " << uv_err_name(err));
		delete work;
	}
}

void P2PServer::download_missing_blocks()
{
	check_event_loop_thread(__func__);

	if (!m_lookForMissingBlocks) {
		return;
	}

	unordered_set<hash> missing_blocks;
	m_pool->side_chain().get_missing_blocks(missing_blocks);

	if (missing_blocks.empty()) {
		m_lookForMissingBlocks = false;
		m_missingBlockRequests.clear();
		m_blockNotifyRequests.clear();
		return;
	}

	if (m_numConnections == 0) {
		return;
	}

	std::vector<P2PClient*> clients;
	clients.reserve(m_numConnections);

	for (P2PClient* client = static_cast<P2PClient*>(m_connectedClientsList->m_next); client != m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
		if (client->is_good()) {
			clients.emplace_back(client);
		}
	}

	if (clients.empty()) {
		return;
	}

	ReadLock lock2(m_cachedBlocksLock);

	// Try to download each block from a random client
	for (const hash& id : missing_blocks) {
		P2PClient* client = clients[get_random64() % clients.size()];

		if (client->m_blockPendingRequests.size() >= MAX_PENDING_BLOCK_REQUESTS) {
			// Too many pending requests to this peer
			continue;
		}

		if (m_cachedBlocks) {
			auto it = m_cachedBlocks->find(id);
			if (it != m_cachedBlocks->end()) {
				LOGINFO(5, "using cached block for id = " << id);
				if (!client->handle_incoming_block_async(it->second)) {
					LOGERR(5, "download_missing_blocks: handle_incoming_block_async failed");
				}
				continue;
			}
		}

		const auto it = m_missingBlockRequests.emplace(client->m_peerId, hash64(id));
		if (!it.second) {
			// We already asked this peer about this block
			// Don't try to ask another peer, leave it for another timer tick
			continue;
		}

		const bool result = send(client,
			[&id, client](uint8_t* buf, size_t buf_size) -> size_t
			{
				LOGINFO(5, "[download_missing_blocks] sending BLOCK_REQUEST for id = " << id << " to " << static_cast<char*>(client->m_addrString));

				if (buf_size < 1 + HASH_SIZE) {
					return 0;
				}

				uint8_t* p = buf;

				*(p++) = static_cast<uint8_t>(MessageId::BLOCK_REQUEST);

				memcpy(p, id.h, HASH_SIZE);
				p += HASH_SIZE;

				return p - buf;
			});

		if (result) {
			client->m_blockPendingRequests.push_back(hash64(id));
		}
		else {
			m_missingBlockRequests.erase(it.first);
		}
	}
}

void P2PServer::check_host()
{
	if (!m_pool->startup_finished()) {
		return;
	}

	if (!m_pool->zmq_running()) {
		LOGERR(1, "ZMQ is not running, restarting it");
		m_pool->reconnect_to_host();
		return;
	}

	const uint64_t height = m_pool->miner_data().height;
	const SideChain& side_chain = m_pool->side_chain();

	// If the latest 5 side chain blocks are 2 or more Monero blocks ahead, then the node is probably stuck
	uint32_t counter = 5;
	for (const PoolBlock* b = side_chain.chainTip(); b && (b->m_txinGenHeight >= height + 2); b = side_chain.find_block(b->m_parent)) {
		if (--counter == 0) {
			const Params::Host& host = m_pool->current_host();
			LOGERR(1, "Host " << host.m_displayName << " seems to be stuck, reconnecting");
			m_pool->reconnect_to_host();
			return;
		}
	}

	const uint64_t cur_time = seconds_since_epoch();
	const uint64_t last_active = m_pool->zmq_last_active();

	// If there were no ZMQ messages in the last 5 minutes, then the node is probably stuck
	if (cur_time >= last_active + 300) {
		const uint64_t dt = static_cast<uint64_t>(cur_time - last_active);
		const Params::Host& host = m_pool->current_host();
		LOGERR(1, "no ZMQ messages received from host " << host.m_displayName << " in the last " << dt << " seconds, check your monerod/p2pool/network/firewall setup!!!");
		m_pool->reconnect_to_host();
	}
}

void P2PServer::check_block_template()
{
	if (!m_pool->side_chain().precalcFinished()) {
		return;
	}

	// Force update block template every 20 seconds after the initial sync is done
	if (seconds_since_epoch() >= m_pool->block_template().last_updated() + 20) {
		LOGINFO(4, "block template is 20 seconds old, updating it");
		m_pool->update_block_template_async();
	}
}

void P2PServer::check_for_updates(bool forced) const
{
#ifdef DEV_TEST_SYNC
	constexpr uint64_t check_interval = 60;
#else
	constexpr uint64_t check_interval = 3600;
#endif

	if (!forced && (m_timerCounter % (check_interval / m_timerInterval) != 0)) {
		return;
	}

	const SideChain& s = m_pool->side_chain();

	if ((forced || s.precalcFinished()) && m_newP2PoolVersionDetected && s.p2pool_update_available()) {
		LOGINFO(0, log::LightCyan() << "********************************************************************************");
		LOGINFO(0, log::LightCyan() << "* An updated P2Pool version is available, visit p2pool.io for more information *");
		LOGINFO(0, log::LightCyan() << "********************************************************************************");
	}
}

P2PServer::P2PClient::P2PClient()
	: Client(m_p2pReadBuf, sizeof(m_p2pReadBuf))
	, m_peerId(0)
	, m_connectedTime(0)
	, m_connectedDomain(false)
	, m_broadcastMaxHeight(0)
	, m_expectedMessage(MessageId::HANDSHAKE_CHALLENGE)
	, m_handshakeChallenge(0)
	, m_handshakeSolutionSent(false)
	, m_handshakeComplete(false)
	, m_handshakeInvalid(false)
	, m_listenPort(-1)
	, m_prevPeersSent(0)
	, m_nextOutgoingPeerListRequest(0)
	, m_lastPeerListRequestTime{}
	, m_peerListPendingRequests(0)
	, m_protocolVersion(PROTOCOL_VERSION_1_0)
	, m_SoftwareVersion(0)
	, m_SoftwareID(SoftwareID::P2Pool)
	, m_pingTime(-1)
	, m_lastAlive(0)
	, m_lastBroadcastTimestamp(0)
	, m_lastBlockrequestTimestamp(0)
	, m_broadcastedHashes{}
	, m_broadcastedHashesIndex(0)
	, m_lastMoneroBlockBroadcastDigest{}
	, m_lastAuxJobMessage(0)
{
	m_p2pReadBuf[0] = '\0';
}

void P2PServer::on_shutdown()
{
	save_peer_list();

	uv_timer_stop(&m_timer);
	uv_close(reinterpret_cast<uv_handle_t*>(&m_timer), nullptr);
	{
		MutexLock lock(m_broadcastLock);
		uv_close(reinterpret_cast<uv_handle_t*>(&m_broadcastAsync), nullptr);
	}
	{
		MutexLock lock(m_connectToPeersLock);
		uv_close(reinterpret_cast<uv_handle_t*>(&m_connectToPeersAsync), nullptr);
	}
	{
		MutexLock lock(m_showPeersLock);
		uv_close(reinterpret_cast<uv_handle_t*>(&m_showPeersAsync), nullptr);
	}

#ifdef WITH_MERGE_MINING_DONATION
	{
		MutexLock lock(m_AuxJobBroadcastLock);
		uv_close(reinterpret_cast<uv_handle_t*>(&m_AuxJobBroadcastAsync), nullptr);
	}
#endif

	{
		MutexLock lock(m_MoneroBlocksToBroadcastLock);
		uv_close(reinterpret_cast<uv_handle_t*>(&m_MoneroBlocksToBroadcastAsync), nullptr);
	}

	for (const MoneroBlockBroadcastWork* work : m_pendingMoneroBlockBroadcasts) {
		delete work;
	}
	m_pendingMoneroBlockBroadcasts.clear();
}

void P2PServer::api_update_local_stats()
{
	if (!m_pool->api() || !m_pool->params().m_localStats || m_pool->stopped() || ((m_timerCounter % 30) != 5)) {
		return;
	}

	m_pool->api()->set(p2pool_api::Category::LOCAL, "p2p",
		[this](log::Stream& s)
		{
			const uint64_t cur_time = seconds_since_epoch();

			size_t peer_list_size;
			{
				MutexLock lock(m_peerListLock);
				peer_list_size = m_peerList.size();
			}

			s << "{\"connections\":" << m_numConnections.load()
				<< ",\"incoming_connections\":" << m_numIncomingConnections.load()
				<< ",\"peer_list_size\":" << peer_list_size
				<< ",\"peers\":[";

			bool first = true;

			for (P2PClient* client = static_cast<P2PClient*>(m_connectedClientsList->m_next); client != m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
				if (client->m_listenPort >= 0) {
					char buf[32] = {};
					log::Stream s1(buf);
					if (client->m_SoftwareVersion) {
						s1 << P2PClient::SoftwareDisplayName(client->m_SoftwareID, client->m_SoftwareVersion);
					}

					if (!first) {
						s << ',';
					}

					s << '"'
						<< (client->m_isIncoming ? "I," : "O,")
						<< (cur_time - client->m_connectedTime) << ','
						<< client->m_pingTime << ','
						<< static_cast<const char*>(buf) << ','
						<< client->m_broadcastMaxHeight << ','
						<< static_cast<char*>(client->m_addrString)
						<< '"';

					first = false;
				}
			}

			s << "],\"uptime\":" << cur_time - m_pool->start_time() << ",\"zmq_last_active\":" << (seconds_since_epoch() - m_pool->zmq_last_active()) << '}';
		});
}

#ifdef WITH_MERGE_MINING_DONATION
void P2PServer::broadcast_aux_job_donation_async(const uint8_t* data, uint32_t data_size, uint64_t timestamp)
{
	MutexLock lock(m_AuxJobBroadcastLock);

	m_AuxJobBroadcast.job.assign(data, data + data_size);
	m_AuxJobBroadcast.timestamp = timestamp;

	if (!uv_is_closing(reinterpret_cast<uv_handle_t*>(&m_AuxJobBroadcastAsync))) {
		const int err = uv_async_send(&m_AuxJobBroadcastAsync);
		if (err) {
			LOGERR(1, "uv_async_send failed, error " << uv_err_name(err));
		}
	}
}

void P2PServer::broadcast_aux_job_donation_handler()
{
	AuxJobBroadcast auxJobBroadcast;
	{
		MutexLock lock(m_AuxJobBroadcastLock);
		auxJobBroadcast = std::move(m_AuxJobBroadcast);
	}

	if (auxJobBroadcast.job.empty()) {
		return;
	}

	broadcast_aux_job_donation(auxJobBroadcast.job.data(), static_cast<uint32_t>(auxJobBroadcast.job.size()), auxJobBroadcast.timestamp, nullptr, false);
}
#endif

void P2PServer::broadcast_aux_job_donation(const uint8_t* data, uint32_t data_size, uint64_t timestamp, const P2PClient* source, bool duplicate_check_done)
{
	check_event_loop_thread(__func__);

	if (!duplicate_check_done) {
		hash digest;
		SHA256(data, data_size, digest.h);

		// Every message can be received from multiple peers, so broadcast it only once
		if (!m_auxJobMessages.emplace(hash64(digest), timestamp).second) {
			return;
		}
	}

	m_auxJobLastMessage.assign(data, data + data_size);
	m_auxJobLastMessageTimestamp = timestamp;

	for (P2PClient* client = static_cast<P2PClient*>(m_connectedClientsList->m_next); client != m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
		if ((source && (client == source)) || !client->is_good() || (client->m_protocolVersion < PROTOCOL_VERSION_1_3)) {
			continue;
		}
		send_aux_job_donation(client, data, data_size);
	}
}

void P2PServer::send_aux_job_donation(P2PServer::P2PClient* client, const uint8_t* data, uint32_t data_size)
{
	const bool result = send(client, [client, data, data_size](uint8_t* buf, size_t buf_size) -> size_t {
		LOGINFO(6, "sending AUX_JOB_DONATION to " << static_cast<char*>(client->m_addrString));

		if (buf_size < 1 + sizeof(uint32_t) + data_size) {
			return 0;
		}

		uint8_t* p = buf;

		*(p++) = static_cast<uint8_t>(MessageId::AUX_JOB_DONATION);

		memcpy(p, &data_size, sizeof(uint32_t));
		p += sizeof(uint32_t);

		memcpy(p, data, data_size);
		p += data_size;

		return p - buf;
	});

	if (!result) {
		LOGWARN(5, "failed to send AUX_JOB_DONATION to " << static_cast<char*>(client->m_addrString) << ", disconnecting");
		client->close();
	}
}

void P2PServer::clean_aux_job_messages()
{
	if ((m_timerCounter & 255) != 0) {
		return;
	}

	if (m_auxJobMessages.empty()) {
		return;
	}

	const uint64_t cur_time = time(nullptr);

	for (auto it = m_auxJobMessages.begin(); it != m_auxJobMessages.end();) {
		// Delete old messages only after 3x the timeout to give some leeway for system clock adjustments
		if (cur_time > it->second + static_cast<uint64_t>(AUX_JOB_TIMEOUT * 3)) {
			it = m_auxJobMessages.erase(it);
		}
		else {
			++it;
		}
	}
}

void P2PServer::clean_monero_block_broadcasts()
{
	if ((m_timerCounter & 255) != 0) {
		return;
	}

	MutexLock lock(m_MoneroBlockBroadcastsLock);

	if (m_MoneroBlockBroadcasts.empty()) {
		return;
	}

	const uint64_t cur_time = seconds_since_epoch();

	for (auto it = m_MoneroBlockBroadcasts.begin(); it != m_MoneroBlockBroadcasts.end();) {
		if (cur_time > it->second + MONERO_BROADCAST_TIMEOUT) {
			it = m_MoneroBlockBroadcasts.erase(it);
		}
		else {
			++it;
		}
	}
}

void P2PServer::submit_monero_blocks()
{
	if (m_MoneroBlocksToSubmit.empty()) {
		return;
	}

	LOGINFO(6, "submit_monero_blocks: started, queue size = " << m_MoneroBlocksToSubmit.size());

	const Params::Host& host = m_pool->current_host();

	const uint64_t t1 = microseconds_since_epoch();

	JSONRPCRequest::call(
		host.m_address,
		host.m_rpcPort,
		m_MoneroBlocksToSubmit.front(),
		host.m_rpcLogin,
		m_socks5Proxy,
		host.m_rpcSSL,
		host.m_rpcSSL_Fingerprint,
		JSONRPCRequest::dummy_callback,
		[this, t1](const JSONRPCRequest::CallbackData& data)
		{
			if (!data.m_error.empty()) {
				LOGERR(3, "submit_monero_blocks: submit_block RPC request failed, error " << data.m_error);
			}
			else {
				LOGINFO(4, "submit_monero_blocks: submit_block RPC completed in " << static_cast<double>(microseconds_since_epoch() - t1) / 1e3 << " ms");
			}

			if (!m_MoneroBlocksToSubmit.empty()) {
				m_MoneroBlocksToSubmit.pop_front();
			}
			LOGINFO(6, "submit_monero_blocks: finished, queue size = " << m_MoneroBlocksToSubmit.size());

			submit_monero_blocks();
		},
		&m_loop
	);
}

void P2PServer::broadcast_monero_block_async(std::vector<std::vector<uint8_t>>&& blobs)
{
	MutexLock lock(m_MoneroBlocksToBroadcastLock);

	if (m_MoneroBlocksToBroadcast.empty()) {
		m_MoneroBlocksToBroadcast = std::move(blobs);
	}
	else {
		m_MoneroBlocksToBroadcast.reserve(m_MoneroBlocksToBroadcast.size() + blobs.size());

		for (std::vector<uint8_t>& v : blobs) {
			m_MoneroBlocksToBroadcast.emplace_back(std::move(v));
		}
	}

	if (!uv_is_closing(reinterpret_cast<uv_handle_t*>(&m_MoneroBlocksToBroadcastAsync))) {
		const int err = uv_async_send(&m_MoneroBlocksToBroadcastAsync);
		if (err) {
			LOGERR(1, "uv_async_send failed, error " << uv_err_name(err));
		}
	}
}

void P2PServer::broadcast_monero_block_handler()
{
	std::vector<std::vector<uint8_t>> blobs;
	{
		MutexLock lock(m_MoneroBlocksToBroadcastLock);
		blobs = std::move(m_MoneroBlocksToBroadcast);
	}

	for (const std::vector<uint8_t>& blob : blobs) {
		if (!blob.empty()) {
			broadcast_monero_block(blob.data(), static_cast<uint32_t>(blob.size()), nullptr, false);
		}
	}
}

void P2PServer::broadcast_monero_block(const uint8_t* data, uint32_t data_size, const P2PClient* source, bool duplicate_check_done)
{
	check_event_loop_thread(__func__);

	if (data_size < sizeof(MoneroBlockBroadcastHeader)) {
		LOGWARN(3, "broadcast_monero_block: data_size is too small: " << data_size);
		return;
	}

	if (data_size > max_block_size()) {
		LOGWARN(3, "broadcast_monero_block: data_size is too big: " << data_size);
		return;
	}

	hash digest;
	SHA256(data + sizeof(MoneroBlockBroadcastHeader), data_size - sizeof(MoneroBlockBroadcastHeader), digest.h);

	if (!duplicate_check_done && !store_monero_block_broadcast(digest)) {
		LOGINFO(6, "broadcast_monero_block: skipping duplicate broadcast");
		return;
	}

	for (P2PClient* client = static_cast<P2PClient*>(m_connectedClientsList->m_next); client != m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
		if ((source && (client == source)) ||
			!client->is_good() ||
			(client->m_protocolVersion < PROTOCOL_VERSION_1_4) ||
			(client->m_lastMoneroBlockBroadcastDigest == digest)) {
			continue;
		}

		const bool result = send(client, [client, data, data_size](uint8_t* buf, size_t buf_size) -> size_t {
			LOGINFO(6, "sending MONERO_BLOCK_BROADCAST to " << static_cast<char*>(client->m_addrString));

			if (buf_size < 1 + sizeof(uint32_t) + data_size) {
				return 0;
			}

			uint8_t* p = buf;

			*(p++) = static_cast<uint8_t>(MessageId::MONERO_BLOCK_BROADCAST);

			memcpy(p, &data_size, sizeof(uint32_t));
			p += sizeof(uint32_t);

			memcpy(p, data, data_size);
			p += data_size;

			return p - buf;
		});

		if (!result) {
			LOGWARN(5, "failed to send MONERO_BLOCK_BROADCAST to " << static_cast<char*>(client->m_addrString) << ", disconnecting");
			client->close();
		}
	}
}

bool P2PServer::store_monero_block_broadcast(const hash& digest)
{
	// Every message can be received from multiple peers, so broadcast it only once
	MutexLock lock(m_MoneroBlockBroadcastsLock);
	return m_MoneroBlockBroadcasts.emplace(hash64(digest), seconds_since_epoch()).second;
}

bool P2PServer::forget_monero_block_broadcast(const hash& digest)
{
	MutexLock lock(m_MoneroBlockBroadcastsLock);
	return m_MoneroBlockBroadcasts.erase(hash64(digest)) != 0;
}

P2PServer::P2PClient::~P2PClient()
{
}

void P2PServer::P2PClient::reset()
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);

	if (server) {
		if (server->m_fastestPeer == this) {
			server->m_fastestPeer = nullptr;
		}
		if ((m_addressType == AddressType::DomainName) && m_connectedDomain) {
			if (server->m_isI2P == true) {
				--server->m_numI2PConnections;
			} else {
				--server->m_numOnionConnections;
			}
		}

		for (uint64_t id : m_blockPendingRequests) {
			if (id) {
				server->m_missingBlockRequests.erase(std::make_pair(m_peerId, id));
				server->m_blockNotifyRequests.erase(id);
			}
		}
	}

	Client::reset();

	m_peerId = 0;
	m_connectedTime = 0;
	m_connectedDomain = false;
	m_broadcastMaxHeight = 0;
	m_expectedMessage = MessageId::HANDSHAKE_CHALLENGE;
	m_handshakeChallenge = 0;
	m_handshakeSolutionSent = false;
	m_handshakeComplete = false;
	m_handshakeInvalid = false;
	m_listenPort = -1;
	m_prevPeersSent = 0;
	m_nextOutgoingPeerListRequest = 0;
	m_lastPeerListRequestTime = {};
	m_peerListPendingRequests = 0;
	m_protocolVersion = PROTOCOL_VERSION_1_0;
	m_SoftwareVersion = 0;
	m_SoftwareID = SoftwareID::P2Pool;
	m_pingTime = -1;
	m_blockPendingRequests.clear();
	m_lastAlive = 0;
	m_lastBroadcastTimestamp = 0;
	m_lastBlockrequestTimestamp = 0;

	for (hash& h : m_broadcastedHashes) {
		h = {};
	}
	m_broadcastedHashesIndex = 0;

	m_lastMoneroBlockBroadcastDigest = {};
	m_lastAuxJobMessage = 0;
}

bool P2PServer::P2PClient::on_connect_pre()
{
	const uint64_t cur_time = seconds_since_epoch();

	m_connectedTime = cur_time;
	m_lastAlive = cur_time;

	return true;
}

bool P2PServer::P2PClient::on_connect()
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);

	if (!server) {
		return false;
	}

	if (m_isIncoming && (server->m_numIncomingConnections > server->m_maxIncomingPeers)) {
		LOGINFO(5, "Connection from " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " rejected (incoming connections limit was reached)");
		return false;
	}

	// Don't allow multiple connections to/from the same IP or domain (except localhost which can have up to 10 incoming connections)
	if ((m_addressType == AddressType::DomainName) || !m_addr.is_localhost()) {
		for (P2PClient* client = static_cast<P2PClient*>(server->m_connectedClientsList->m_next); client != server->m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
			if (client == this) {
				continue;
			}

			bool same = false;

			if ((m_addressType == AddressType::DomainName) && (client->m_addressType == AddressType::DomainName)) {
				const char* a = strchr(m_addrString,         ':');
				const char* b = strchr(client->m_addrString, ':');

				const size_t a_len = a ? (a - m_addrString)         : strlen(m_addrString);
				const size_t b_len = b ? (b - client->m_addrString) : strlen(client->m_addrString);

				same = (a_len == b_len) && (memcmp(client->m_addrString, m_addrString, a_len) == 0);
			}
			else if ((m_addressType != AddressType::DomainName) && (client->m_addressType != AddressType::DomainName)) {
				// First catch the exact match between different combinations of IPv4 and IPv4-mapped IPv6 addresses
				same = client->m_addr == m_addr;

				// For full IPv6 addresses, check the /64 prefix
				if (!same && !m_addr.is_ipv4_prefix() && !client->m_addr.is_ipv4_prefix()) {
					same = memcmp(client->m_addr.data, m_addr.data, sizeof(m_addr.data) - 8) == 0;
				}
			}

			if (same) {
				LOGINFO(5, "peer " << static_cast<char*>(m_addrString) << " is already connected as " << static_cast<char*>(client->m_addrString));
				return false;
			}
		}
	}

	if (m_isIncoming && m_addr.is_localhost()) {
		uint32_t n = 0;

		for (P2PClient* c = static_cast<P2PClient*>(server->m_connectedClientsList->m_next); c != server->m_connectedClientsList; c = static_cast<P2PClient*>(c->m_next)) {
			if (c->m_isIncoming && (c->m_addressType != AddressType::DomainName) && c->m_addr.is_localhost()) {
				++n;

				// No more than 10 (by default) incoming localhost connections (including this one)
				if (n > server->m_maxIncomingPeersLocalhost) {
					LOGINFO(5, "Connection from " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " rejected (incoming localhost connections limit was reached)");
					return false;
				}
			}
		}
	}

	if (m_addressType == AddressType::DomainName) {
		m_connectedDomain = true;

		if (server->m_isI2P == true) {
			++server->m_numI2PConnections;
		} else {
			++server->m_numOnionConnections;
		}
	}

	return send_handshake_challenge();
}

bool P2PServer::P2PClient::on_read(const char* data, uint32_t size)
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);
	if (!server) {
		return false;
	}

	if ((data != m_readBuf + m_numRead) || (data + size > m_readBuf + m_readBufSize)) {
		LOGERR(1, "peer " << static_cast<char*>(m_addrString) << " invalid data pointer or size in on_read()");
		ban(DEFAULT_BAN_TIME);
		server->remove_peer_from_list(this);
		return false;
	}

	m_numRead += size;

	uint8_t* buf_begin = reinterpret_cast<uint8_t*>(m_readBuf);
	uint8_t* buf = buf_begin;
	uint32_t bytes_left = m_numRead;

	uint32_t num_block_requests = 0;
	uint32_t num_peer_list_requests = 0;

	uint32_t bytes_read;
	do {
		if (buf[0] > static_cast<uint8_t>(MessageId::LAST)) {
			LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " sent an unknown message id " << buf[0]);
			ban(DEFAULT_BAN_TIME);
			server->remove_peer_from_list(this);
			return false;
		}

		const MessageId id = static_cast<MessageId>(buf[0]);

		// Peer must complete the handshake challenge before sending any other messages
		if ((!m_handshakeComplete || m_handshakeInvalid) && (id != m_expectedMessage)) {
			LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " didn't send handshake messages first");
			ban(DEFAULT_BAN_TIME);
			server->remove_peer_from_list(this);
			return false;
		}

		bytes_read = 0;
		switch (id)
		{
		case MessageId::HANDSHAKE_CHALLENGE:
			if (m_handshakeComplete) {
				LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an unexpected HANDSHAKE_CHALLENGE");
				ban(DEFAULT_BAN_TIME);
				server->remove_peer_from_list(this);
				return false;
			}

			LOGINFO(5, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent HANDSHAKE_CHALLENGE");

			if (bytes_left >= 1 + CHALLENGE_SIZE + sizeof(uint64_t)) {
				bytes_read = 1 + CHALLENGE_SIZE + sizeof(uint64_t);
				if (!on_handshake_challenge(buf + 1)) {
					ban(DEFAULT_BAN_TIME);
					server->remove_peer_from_list(this);
					return false;
				}
				m_expectedMessage = MessageId::HANDSHAKE_SOLUTION;
			}
			break;

		case MessageId::HANDSHAKE_SOLUTION:
			if (m_handshakeComplete) {
				LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an unexpected HANDSHAKE_SOLUTION");
				ban(DEFAULT_BAN_TIME);
				server->remove_peer_from_list(this);
				return false;
			}

			LOGINFO(5, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent HANDSHAKE_SOLUTION");

			if (bytes_left >= 1 + HASH_SIZE + CHALLENGE_SIZE) {
				bytes_read = 1 + HASH_SIZE + CHALLENGE_SIZE;
				if (!on_handshake_solution(buf + 1)) {
					ban(DEFAULT_BAN_TIME);
					server->remove_peer_from_list(this);
					return false;
				}
			}
			break;

		case MessageId::LISTEN_PORT:
			if (m_listenPort >= 0) {
				LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an unexpected LISTEN_PORT");
				ban(DEFAULT_BAN_TIME);
				server->remove_peer_from_list(this);
				return false;
			}

			LOGINFO(5, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent LISTEN_PORT");

			if (bytes_left >= 1 + sizeof(int32_t)) {
				bytes_read = 1 + sizeof(int32_t);
				if (!on_listen_port(buf + 1)) {
					ban(DEFAULT_BAN_TIME);
					server->remove_peer_from_list(this);
					return false;
				}
			}
			break;

		case MessageId::BLOCK_REQUEST:
			++num_block_requests;
			if (num_block_requests > MAX_PENDING_BLOCK_REQUESTS * 4) {
				LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent too many BLOCK_REQUEST messages at once");
				ban(DEFAULT_BAN_TIME);
				server->remove_peer_from_list(this);
				return false;
			}

			LOGINFO(5, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent BLOCK_REQUEST");

			if (bytes_left >= 1 + HASH_SIZE) {
				bytes_read = 1 + HASH_SIZE;
				if (!on_block_request(buf + 1)) {
					ban(DEFAULT_BAN_TIME);
					server->remove_peer_from_list(this);
					return false;
				}
			}
			break;

		case MessageId::BLOCK_RESPONSE:
			if (m_blockPendingRequests.empty()) {
				LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an unexpected BLOCK_RESPONSE");
				ban(DEFAULT_BAN_TIME);
				server->remove_peer_from_list(this);
				return false;
			}

			LOGINFO(5, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent BLOCK_RESPONSE");

			if (bytes_left >= 1 + sizeof(uint32_t)) {
				const uint32_t block_size = read_unaligned(reinterpret_cast<uint32_t*>(buf + 1));

				if (block_size > server->max_block_size()) {
					LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent too big BLOCK_RESPONSE");
					ban(DEFAULT_BAN_TIME);
					server->remove_peer_from_list(this);
					return false;
				}

				if (bytes_left >= 1 + sizeof(uint32_t) + block_size) {
					bytes_read = 1 + sizeof(uint32_t) + block_size;

					const uint64_t expected_id = m_blockPendingRequests.front();
					m_blockPendingRequests.pop_front();

					server->m_missingBlockRequests.erase(std::make_pair(m_peerId, expected_id));
					server->m_blockNotifyRequests.erase(expected_id);

					if (!on_block_response(buf + 1 + sizeof(uint32_t), block_size, expected_id)) {
						ban(DEFAULT_BAN_TIME);
						server->remove_peer_from_list(this);
						return false;
					}
				}
			}
			break;

		case MessageId::BLOCK_BROADCAST:
		case MessageId::BLOCK_BROADCAST_COMPACT:
			{
				const bool compact = (id == MessageId::BLOCK_BROADCAST_COMPACT);
				LOGINFO(6, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent " << (compact ? "BLOCK_BROADCAST_COMPACT" : "BLOCK_BROADCAST"));

				if (bytes_left >= 1 + sizeof(uint32_t)) {
					const uint32_t block_size = read_unaligned(reinterpret_cast<uint32_t*>(buf + 1));

					if (block_size > server->max_block_size()) {
						LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent too big " << (compact ? "BLOCK_BROADCAST_COMPACT" : "BLOCK_BROADCAST"));
						ban(DEFAULT_BAN_TIME);
						server->remove_peer_from_list(this);
						return false;
					}

					if (bytes_left >= 1 + sizeof(uint32_t) + block_size) {
						bytes_read = 1 + sizeof(uint32_t) + block_size;
						if (!on_block_broadcast(buf + 1 + sizeof(uint32_t), block_size, compact)) {
							ban(DEFAULT_BAN_TIME);
							server->remove_peer_from_list(this);
							return false;
						}
					}
				}
			}
			break;

		case MessageId::PEER_LIST_REQUEST:
			++num_peer_list_requests;
			if (num_peer_list_requests > 10) {
				LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent too many PEER_LIST_REQUEST messages at once");
				ban(DEFAULT_BAN_TIME);
				server->remove_peer_from_list(this);
				return false;
			}

			LOGINFO(6, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent PEER_LIST_REQUEST");

			if (bytes_left >= 1) {
				bytes_read = 1;
				if (!on_peer_list_request(buf + 1)) {
					ban(DEFAULT_BAN_TIME);
					server->remove_peer_from_list(this);
					return false;
				}
			}
			break;

		case MessageId::PEER_LIST_RESPONSE:
			if (m_peerListPendingRequests <= 0) {
				LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an unexpected PEER_LIST_RESPONSE");
				ban(DEFAULT_BAN_TIME);
				server->remove_peer_from_list(this);
				return false;
			}

			LOGINFO(6, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent PEER_LIST_RESPONSE");

			if (bytes_left >= 2) {
				const uint32_t num_peers = buf[1];
				if (num_peers > PEER_LIST_RESPONSE_MAX_PEERS) {
					LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " sent too long peer list (" << num_peers << ')');
					ban(DEFAULT_BAN_TIME);
					server->remove_peer_from_list(this);
					return false;
				}

				if (bytes_left >= 2u + num_peers * 19u) {
					bytes_read = 2u + num_peers * 19u;

					using namespace std::chrono;
					m_pingTime = std::max<int64_t>(duration_cast<milliseconds>(high_resolution_clock::now() - m_lastPeerListRequestTime).count(), 0);

					--m_peerListPendingRequests;
					on_peer_list_response(buf + 1);
				}
			}
			break;

		case MessageId::BLOCK_NOTIFY:
			LOGINFO(6, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent BLOCK_NOTIFY");

			if (bytes_left >= 1 + HASH_SIZE) {
				bytes_read = 1 + HASH_SIZE;
				on_block_notify(buf + 1);
			}
			break;

		case MessageId::AUX_JOB_DONATION:
			LOGINFO(6, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent AUX_JOB_DONATION");

			if (bytes_left >= 1 + sizeof(uint32_t)) {
				const uint32_t msg_size = read_unaligned(reinterpret_cast<uint32_t*>(buf + 1));

				if (msg_size > server->max_block_size()) {
					LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent too big AUX_JOB_DONATION");
					ban(DEFAULT_BAN_TIME);
					server->remove_peer_from_list(this);
					return false;
				}

				if (bytes_left >= 1 + sizeof(uint32_t) + msg_size) {
					bytes_read = 1 + sizeof(uint32_t) + msg_size;

					if (!on_aux_job_donation(buf + 1 + sizeof(uint32_t), msg_size)) {
						ban(DEFAULT_BAN_TIME);
						server->remove_peer_from_list(this);
						return false;
					}
				}
			}
			break;

		case MessageId::MONERO_BLOCK_BROADCAST:
			LOGINFO(6, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent MONERO_BLOCK_BROADCAST (" << bytes_left << " bytes in the buffer)");

			if (bytes_left >= 1 + sizeof(uint32_t)) {
				const uint32_t msg_size = read_unaligned(reinterpret_cast<uint32_t*>(buf + 1));

				if (msg_size > server->max_block_size()) {
					LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent too big MONERO_BLOCK_BROADCAST");
					ban(DEFAULT_BAN_TIME);
					server->remove_peer_from_list(this);
					return false;
				}

				if (bytes_left >= 1 + sizeof(uint32_t) + msg_size) {
					bytes_read = 1 + sizeof(uint32_t) + msg_size;

					if (!on_monero_block_broadcast(buf + 1 + sizeof(uint32_t), msg_size)) {
						ban(DEFAULT_BAN_TIME);
						server->remove_peer_from_list(this);
						return false;
					}
				}
			}
			break;
		}

		// If we have more than 4 MB pending writes to this peer, disconnect - because this peer is either dead or malicious
		const size_t n = uv_stream_get_write_queue_size(reinterpret_cast<uv_stream_t*>(&m_socket));
		if (n > 4194304U) {
			LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " write queue is full (" << n << " bytes), disconnecting this peer");
			return false;
		}

		if (bytes_read) {
			buf += bytes_read;
			bytes_left -= bytes_read;
			m_lastAlive = seconds_since_epoch();
		}
	} while (bytes_read && bytes_left);

	// Move the possible unfinished message to the beginning of m_readBuf to free up more space for reading
	if (buf != buf_begin) {
		m_numRead = static_cast<uint32_t>(buf_begin + m_numRead - buf);
		if (m_numRead > 0) {
			memmove(m_readBuf, buf, m_numRead);
		}
	}

	return true;
}

void P2PServer::P2PClient::on_read_failed(int /*err*/)
{
	on_disconnected();
}

void P2PServer::P2PClient::on_disconnected()
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);

	if (server && (server->m_fastestPeer == this)) {
		server->m_fastestPeer = nullptr;
	}

	m_pingTime = -1;

	if (!m_handshakeComplete) {
		LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " disconnected before finishing handshake");

		ban(DEFAULT_BAN_TIME);
		if (server) {
			server->remove_peer_from_list(this);
		}
	}
}

bool P2PServer::P2PClient::send_handshake_challenge()
{
	P2PServer* owner = static_cast<P2PServer*>(m_owner);
	m_handshakeChallenge = owner->get_random64();

	return owner->send(this,
		[this, owner](uint8_t* buf, size_t buf_size) -> size_t
		{
			LOGINFO(5, "sending HANDSHAKE_CHALLENGE to " << static_cast<char*>(m_addrString));

			if (buf_size < 1 + CHALLENGE_SIZE + sizeof(uint64_t)) {
				return 0;
			}

			uint8_t* p = buf;

			*(p++) = static_cast<uint8_t>(MessageId::HANDSHAKE_CHALLENGE);

			uint64_t k = m_handshakeChallenge;
			for (int i = 0; i < CHALLENGE_SIZE; ++i) {
				*(p++) = k & 0xFF;
				k >>= 8;
			}

			bool is_tor = false;
			bool is_i2p = false;

			if (m_isIncoming && (m_addressType != AddressType::DomainName) && m_addr.is_localhost()) {
				// Incoming localhost connection. See if TOR/I2P are configured.
				// Mixed TOR/I2P will make it choose a special "TOR+I2P" peer ID in get_peerId.
				// This is a compromise we have to make - no way to distinguish TOR/I2P here.
				const Params& params = owner->m_pool->params();

				is_tor = !params.m_onionPubkey.empty();
				is_i2p = !params.m_i2pDestinationHash.empty();
			}
			else if ((m_addressType == AddressType::DomainName) && !m_isIncoming && (strstr(m_addrString, ".onion:"))) {
				is_tor = true;
				is_i2p = false;
			}
			else if ((m_addressType == AddressType::DomainName) && !m_isIncoming && (strstr(m_addrString, ".b32.i2p:"))) {
				is_tor = false;
				is_i2p = true;
			}
			else if ((m_addressType != AddressType::DomainName) && !(m_isIncoming && m_addr.is_localhost())) {
				is_tor = false;
				is_i2p = false;
			}

			k = owner->get_peerId(is_tor, is_i2p);
			memcpy(p, &k, sizeof(uint64_t));
			p += sizeof(uint64_t);

			return p - buf;
		});
}

void P2PServer::P2PClient::send_handshake_solution(const uint8_t (&challenge)[CHALLENGE_SIZE])
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);

	struct Work
	{
		uv_work_t req = {};
		P2PClient* client = nullptr;
		P2PServer* server = nullptr;
		uint32_t reset_counter = 0;
		bool is_incoming = false;

		uint8_t challenge[CHALLENGE_SIZE] = {};
		uint64_t salt = 0;
		uint8_t solution_salt[CHALLENGE_SIZE] = {};
		hash solution;
	};

	Work* work = new Work{};
	work->req.data = work;
	work->client = this;
	work->server = server;
	work->reset_counter = m_resetCounter.load();
	work->is_incoming = m_isIncoming;

	memcpy(work->challenge, challenge, CHALLENGE_SIZE);
	work->salt = server->get_random64();

	const int err = uv_queue_work(&server->m_loop, &work->req,
		[](uv_work_t* req)
		{
			BACKGROUND_JOB_START(P2PServer::send_handshake_solution);

			Work* work = reinterpret_cast<Work*>(req->data);
			const std::vector<uint8_t>& consensus_id = work->server->m_pool->side_chain().consensus_id();
			const int consensus_id_size = static_cast<int>(consensus_id.size());

			for (size_t iter = 1;; ++iter, ++work->salt) {
				uint64_t k = work->salt;
				for (size_t i = 0; i < CHALLENGE_SIZE; ++i) {
					work->solution_salt[i] = k & 0xFF;
					k >>= 8;
				}

				keccak_custom(
					[work, &consensus_id, consensus_id_size](int offset) -> uint8_t
					{
						if (offset < CHALLENGE_SIZE) {
							return work->challenge[offset];
						}
						offset -= CHALLENGE_SIZE;

						if (offset < consensus_id_size) {
							return consensus_id[offset];
						}

						return work->solution_salt[offset - consensus_id_size];
					}, CHALLENGE_SIZE * 2 + static_cast<int>(consensus_id.size()), work->solution.h, HASH_SIZE);

				// We might've been disconnected while working on the challenge, do nothing in this case
				if (work->client->is_gone(work->reset_counter)) {
					return;
				}

				if (work->is_incoming) {
					// This is an incoming connection, so it must do PoW, not us
					return;
				}

				const uint64_t* value = work->solution.u64();

				uint64_t high;
				umul128(value[HASH_SIZE / sizeof(uint64_t) - 1], CHALLENGE_DIFFICULTY, &high);

				if (high == 0) {
					LOGINFO(5, "found handshake challenge solution after " << iter << " iterations");
					return;
				}
			}
		},
		[](uv_work_t* req, int)
		{
			Work* work = reinterpret_cast<Work*>(req->data);

			ON_SCOPE_LEAVE(
				[work]()
				{
					delete work;
					BACKGROUND_JOB_STOP(P2PServer::send_handshake_solution);
				});

			// We might've been disconnected while working on the challenge, do nothing in this case
			if (work->client->is_gone(work->reset_counter)) {
				return;
			}

			const bool result = work->server->send(work->client,
				[work](uint8_t* buf, size_t buf_size) -> size_t
				{
					LOGINFO(5, "sending HANDSHAKE_SOLUTION to " << static_cast<char*>(work->client->m_addrString));

					if (buf_size < 1 + HASH_SIZE + CHALLENGE_SIZE + 1 + sizeof(int32_t) + 1 + HASH_SIZE) {
						return 0;
					}

					uint8_t* p = buf;

					*(p++) = static_cast<uint8_t>(MessageId::HANDSHAKE_SOLUTION);

					memcpy(p, work->solution.h, HASH_SIZE);
					p += HASH_SIZE;

					memcpy(p, work->solution_salt, CHALLENGE_SIZE);
					p += CHALLENGE_SIZE;

					if (work->client->m_handshakeComplete && !work->client->m_handshakeInvalid) {
						work->client->on_after_handshake(p);
					}

					return p - buf;
				});

			if (result) {
				work->client->m_handshakeSolutionSent = true;

				if (work->client->m_handshakeComplete && work->client->m_handshakeInvalid) {
					work->client->ban(DEFAULT_BAN_TIME);
					work->server->remove_peer_from_list(work->client);
					work->client->close();
				}
			}
			else {
				work->client->close();
			}
		});

	if (err) {
		LOGERR(1, "send_handshake_solution: uv_queue_work failed, error " << uv_err_name(err));
		delete work;
	}
}

bool P2PServer::P2PClient::check_handshake_solution(const hash& solution, const uint8_t (&solution_salt)[CHALLENGE_SIZE]) const
{
	const std::vector<uint8_t>& consensus_id = static_cast<const P2PServer*>(m_owner)->m_pool->side_chain().consensus_id();
	const int consensus_id_size = static_cast<int>(consensus_id.size());

	uint8_t challenge[CHALLENGE_SIZE];

	uint64_t k = m_handshakeChallenge;
	for (size_t i = 0; i < CHALLENGE_SIZE; ++i) {
		challenge[i] = k & 0xFF;
		k >>= 8;
	}

	hash check{};
	keccak_custom(
		[&challenge, &solution_salt, &consensus_id, consensus_id_size](int offset) -> uint8_t
		{
			if (offset < CHALLENGE_SIZE) {
				return challenge[offset];
			}
			offset -= CHALLENGE_SIZE;

			if (offset < consensus_id_size) {
				return consensus_id[offset];
			}

			return solution_salt[offset - consensus_id_size];
		}, CHALLENGE_SIZE * 2 + static_cast<int>(consensus_id.size()), check.h, HASH_SIZE);

	return solution == check;
}

bool P2PServer::P2PClient::on_handshake_challenge(const uint8_t* buf)
{
	const P2PServer* server = static_cast<P2PServer*>(m_owner);
	server->check_event_loop_thread(__func__);

	uint8_t challenge[CHALLENGE_SIZE];
	memcpy(challenge, buf, CHALLENGE_SIZE);

	uint64_t peer_id;
	memcpy(&peer_id, buf + CHALLENGE_SIZE, sizeof(uint64_t));

	if (peer_id == 0) {
		LOGWARN(5, "Peer " << static_cast<const char*>(m_addrString) << " uses invalid peer id 0");
		return false;
	}

	for (size_t i = 0, n = array_size(server->m_peerId); i < n; ++i) {
		if (peer_id == server->m_peerId[i]) {
			LOGWARN(5, "tried to connect to self at " << static_cast<const char*>(m_addrString));
			return false;
		}
	}

	m_peerId = peer_id;

	auto is_domain = [](const P2PClient* c) {
		return (c->m_addressType == AddressType::DomainName) || (c->m_isIncoming && c->m_addr.is_localhost());
	};

	for (const P2PClient* client = static_cast<P2PClient*>(server->m_connectedClientsList->m_next); client != server->m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
		if ((client != this) && (client->m_peerId == peer_id)) {
			// Peers use different IDs for different domains
			if (is_domain(client) == is_domain(this)) {
				LOGWARN(5, "tried to connect to the same peer twice: current connection " << static_cast<const char*>(client->m_addrString) << ", new connection " << static_cast<const char*>(m_addrString));
				close();
				return true;
			}
		}
	}

	send_handshake_solution(challenge);
	return true;
}

bool P2PServer::P2PClient::on_handshake_solution(const uint8_t* buf)
{
	hash solution;
	uint8_t solution_salt[CHALLENGE_SIZE];
	memcpy(&solution, buf, HASH_SIZE);
	memcpy(solution_salt, buf + HASH_SIZE, CHALLENGE_SIZE);

	// Check that incoming connection provided enough PoW
	if (m_isIncoming) {
		const uint64_t* value = solution.u64();

		uint64_t high;
		umul128(value[HASH_SIZE / sizeof(uint64_t) - 1], CHALLENGE_DIFFICULTY, &high);

		if (high) {
			LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " handshake doesn't have enough PoW");
			m_handshakeInvalid = true;
		}
	}

	if (!check_handshake_solution(solution, solution_salt)) {
		LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " handshake failed");
		m_handshakeInvalid = true;
	}

	m_handshakeComplete = true;

	if (!m_handshakeInvalid) {
		LOGINFO(5, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " handshake completed");
	}

	if (m_handshakeSolutionSent) {
		if (m_handshakeInvalid) {
			return false;
		}

		return m_owner->send(this,
			[this](uint8_t* buf, size_t buf_size) -> size_t
			{
				LOGINFO(5, "sending LISTEN_PORT and BLOCK_REQUEST for the chain tip to " << static_cast<char*>(m_addrString));

				if (buf_size < 1 + sizeof(int32_t) + 1 + HASH_SIZE) {
					return 0;
				}

				uint8_t* p = buf;
				on_after_handshake(p);
				return p - buf;
			});
	}

	return true;
}

void P2PServer::P2PClient::on_after_handshake(uint8_t* &p)
{
	LOGINFO(5, "sending LISTEN_PORT to " << static_cast<char*>(m_addrString));
	*(p++) = static_cast<uint8_t>(MessageId::LISTEN_PORT);

	const int32_t port = m_owner->external_listen_port();
	memcpy(p, &port, sizeof(port));
	p += sizeof(port);

	LOGINFO(5, "sending BLOCK_REQUEST for the chain tip to " << static_cast<char*>(m_addrString));
	*(p++) = static_cast<uint8_t>(MessageId::BLOCK_REQUEST);

	hash zero_hash;
	memcpy(p, zero_hash.h, HASH_SIZE);
	p += HASH_SIZE;

	m_blockPendingRequests.push_back(0);
	m_lastBroadcastTimestamp = seconds_since_epoch();
}

bool P2PServer::P2PClient::on_listen_port(const uint8_t* buf)
{
	int32_t port;
	memcpy(&port, buf, sizeof(port));

	if ((port <= 0) || (port >= 65536)) {
		LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " sent an invalid listen port number");
		return false;
	}

	m_listenPort = port;

	if (m_addressType != AddressType::DomainName) {
		static_cast<P2PServer*>(m_owner)->update_peer_in_list(isV6(), m_addr, port);
	}

	return true;
}

bool P2PServer::P2PClient::on_block_request(const uint8_t* buf)
{
	m_lastBlockrequestTimestamp = seconds_since_epoch();

	hash id;
	memcpy(id.h, buf, HASH_SIZE);

	P2PServer* server = static_cast<P2PServer*>(m_owner);
	const SideChain& sidechain = server->m_pool->side_chain();

	std::vector<uint8_t> blob;
	const PoolBlock* block = sidechain.get_block_blob(id, blob);

	if (!block && !id.empty()) {
		LOGWARN(5, "got a request for block with id " << id << " but couldn't find it");
	}

	// Notifications about parent and uncle blocks to speed up syncing
	// Only notify about blocks we actually have: a peer relies on these hashes to decide whether it
	// can send us pruned/compact blocks, and we'd ban it if it sent one referencing a block we lack.
	std::vector<hash> notify_blocks;

	if (block && (m_protocolVersion >= PROTOCOL_VERSION_1_2)) {
		notify_blocks.reserve(block->m_uncles.size() + 2);

		const PoolBlock* parent = sidechain.find_block(block->m_parent);
		if (parent) {
			notify_blocks.push_back(block->m_parent);
		}

		for (const hash& uncle : block->m_uncles) {
			if (sidechain.find_block(uncle)) {
				notify_blocks.push_back(uncle);
			}
		}

		if (parent && sidechain.find_block(parent->m_parent)) {
			notify_blocks.push_back(parent->m_parent);
		}
	}

	return server->send(this,
		[this, &blob, &notify_blocks](uint8_t* buf, size_t buf_size) -> size_t
		{
			LOGINFO(5, "sending BLOCK_RESPONSE to " << static_cast<char*>(m_addrString));

			const uint32_t len = static_cast<uint32_t>(blob.size());

			if (buf_size < 1 + sizeof(uint32_t) + len) {
				return 0;
			}

			uint8_t* p = buf;

			if (buf_size >= 1 + sizeof(uint32_t) + len + notify_blocks.size() * (1 + HASH_SIZE)) {
				for (const hash& id : notify_blocks) {
					LOGINFO(6, "sending BLOCK_NOTIFY for " << id << " to " << static_cast<char*>(m_addrString));

					*(p++) = static_cast<uint8_t>(MessageId::BLOCK_NOTIFY);

					memcpy(p, id.h, HASH_SIZE);
					p += HASH_SIZE;
				}
			}

			*(p++) = static_cast<uint8_t>(MessageId::BLOCK_RESPONSE);

			memcpy(p, &len, sizeof(uint32_t));
			p += sizeof(uint32_t);

			if (len) {
				memcpy(p, blob.data(), len);
				p += len;
			}

			return p - buf;
		});
}

bool P2PServer::P2PClient::on_block_response(const uint8_t* buf, uint32_t size, uint64_t expected_id)
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);
	const uint64_t cur_time = seconds_since_epoch();

	if (!size) {
		LOGINFO(5, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor() << " sent an empty block response");

		if ((expected_id == 0) && (cur_time >= m_nextOutgoingPeerListRequest)) {
			server->send_peer_list_request(this, cur_time);
		}
		return true;
	}

	const uint64_t received_timestamp = microseconds_since_epoch();

	MutexLock lock(server->m_blockLock);

	const int result = server->deserialize_block(buf, size, false, false, received_timestamp);
	if (result != 0) {
		LOGWARN(3, "peer " << static_cast<char*>(m_addrString) << " sent an invalid block, error " << result);
		return false;
	}

	const PoolBlock* block = server->get_block();

	// Chain tip request
	if (expected_id == 0) {
		const uint64_t peer_height = block->m_txinGenHeight;
		const uint64_t our_height = server->m_pool->miner_data().height;

		if (peer_height + 2 < our_height) {
			LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " is mining on top of a stale block (mainchain height " << peer_height << ", expected >= " << our_height << ')');
			return false;
		}

		m_broadcastMaxHeight = std::max(m_broadcastMaxHeight, block->m_sidechainHeight);
		m_broadcastedHashes[m_broadcastedHashesIndex++ % array_size(&P2PClient::m_broadcastedHashes)] = block->m_sidechainId;

		if (cur_time >= m_nextOutgoingPeerListRequest) {
			server->send_peer_list_request(this, cur_time);
		}
	}
	else if (hash64(block->m_sidechainId) != expected_id) {
		LOGWARN(3, "peer " << static_cast<char*>(m_addrString) << " sent a wrong block: expected " << log::hex_buf(&expected_id) << ", got " << block->m_sidechainId);
		return false;
	}

	const SideChain& side_chain = server->m_pool->side_chain();
	const uint64_t max_time_delta = side_chain.precalcFinished() ? (side_chain.block_time() * side_chain.chain_window_size() * 4) : 0;

	return handle_incoming_block_async(block, max_time_delta);
}

void P2PServer::clean_broadcast_throttle_data()
{
	if ((m_timerCounter % 30) != 7) {
		return;
	}

	const uint64_t t = microseconds_since_epoch();
	const uint64_t time_unit_mcs = (m_pool->side_chain().block_time() * 1'000'000) / 10;

	// The longest of configured timeouts in LIMITS
	const uint64_t timeout = BroadcastThrottle::LIMITS[BroadcastThrottle::N - 1][0] * time_unit_mcs;

	if (t < timeout) {
		return;
	}

	const uint64_t cutoff_time = t - timeout;

	for (auto it = m_broadcastThrottle.begin(); it != m_broadcastThrottle.end();) {
		// If it's too old, remove it
		if (it->second.m_startTime[0] < cutoff_time) {
			it = m_broadcastThrottle.erase(it);
		}
		else {
			++it;
		}
	}
}

bool P2PServer::throttle_broadcast(const P2PClient* client, uint64_t timestamp_mcs)
{
	static_assert(BroadcastThrottle::check_limits(), "BroadcastThrottle::LIMITS has invalid data (numbers must be non-zero and increasing)");

	hash address_hash;

	uint8_t buf[sizeof(client->m_addrString) + 1] = {};

	if (client->m_addressType == Client::AddressType::DomainName) {
		const char* c = strchr(client->m_addrString, ':');
		const size_t addr_len = c ? (c - client->m_addrString) : strlen(client->m_addrString);

		buf[0] = 0; // hash domain separation
		memcpy(buf + 1, client->m_addrString, addr_len);

		SHA256(buf, addr_len + 1, address_hash.h);
	}
	else if (client->m_addr.is_localhost()) {
		buf[0] = 1; // hash domain separation
		memcpy(buf + 1, &client->m_peerId, sizeof(client->m_peerId));

		SHA256(buf, sizeof(client->m_peerId) + 1, address_hash.h);
	}
	else {
		// Use the /64 prefix for IPv6 addresses
		const size_t addr_len = !client->m_addr.is_ipv4_prefix() ? (sizeof(client->m_addr.data) - 8) : sizeof(client->m_addr.data);

		buf[0] = 2; // hash domain separation
		memcpy(buf + 1, client->m_addr.data, addr_len);

		SHA256(buf, addr_len + 1, address_hash.h);
	}

	// 1 second for default block time (P2Pool main/mini), 3 seconds for P2Pool nano
	const uint64_t time_unit_mcs = (m_pool->side_chain().block_time() * 1'000'000) / 10;

	BroadcastThrottle& data = m_broadcastThrottle[address_hash];

	for (size_t i = 0; i < BroadcastThrottle::N; ++i) {
		if (timestamp_mcs >= data.m_startTime[i] + BroadcastThrottle::LIMITS[i][0] * time_unit_mcs) {
			data.m_startTime[i] = timestamp_mcs;
			data.m_count[i] = 1;
		}
		else {
			++data.m_count[i];

			if (data.m_count[i] > BroadcastThrottle::LIMITS[i][1]) {
				LOGWARN(4, "peer " << static_cast<const char*>(client->m_addrString)
					<< " broadcasted " << data.m_count[i] << " blocks in "
					<< (static_cast<double>(timestamp_mcs - data.m_startTime[i]) * 1e-6) << " seconds");

				return true;
			}
		}
	}

	return false;
}

uint64_t P2PServer::max_block_size() const
{
	return PoolBlock::max_block_size(m_pool->network_major_version());
}

bool P2PServer::P2PClient::on_block_broadcast(const uint8_t* buf, uint32_t size, bool compact)
{
	if (!size) {
		LOGWARN(3, "peer " << static_cast<char*>(m_addrString) << " broadcasted an empty block");
		return false;
	}

	const uint64_t received_timestamp = microseconds_since_epoch();

	P2PServer* server = static_cast<P2PServer*>(m_owner);

	if (server->throttle_broadcast(this, received_timestamp)) {
		return false;
	}

	MutexLock lock(server->m_blockLock);

	const int result = server->deserialize_block(buf, size, compact, true, received_timestamp);

	if (result == static_cast<int>(PoolBlock::DeserializeStatus::NEEDS_PARENT_POW)) {
		// A different parent nonce requires RandomX. Request the full child block so its own PoW can be checked on a worker thread.
		on_block_notify(server->get_block()->m_sidechainId.h);
		return true;
	}

	if (result != 0) {
		LOGWARN(3, "peer " << static_cast<char*>(m_addrString) << " sent an invalid block, error " << result);
		return false;
	}

	const PoolBlock* block = server->get_block();

	m_broadcastMaxHeight = std::max(m_broadcastMaxHeight, block->m_sidechainHeight);
	m_broadcastedHashes[m_broadcastedHashesIndex++ % array_size(&P2PClient::m_broadcastedHashes)] = block->m_sidechainId;

	MinerData miner_data = server->m_pool->miner_data();

	if (block->m_prevId != miner_data.prev_id) {
		// This peer is mining on top of a different Monero block, investigate it
		const uint64_t peer_height = block->m_txinGenHeight;
		const uint64_t our_height = miner_data.height;

		if (peer_height < our_height) {
			if (our_height - peer_height < 5) {
				const int64_t elapsed_ms = static_cast<int64_t>(received_timestamp - miner_data.time_received_mcs) / 1000;
				if ((our_height - peer_height > 1) || (elapsed_ms > 10000)) {
					LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " broadcasted a stale block (" << elapsed_ms << " ms late, mainchain height " << peer_height << ", expected >= " << our_height << "), ignoring it");
					return true;
				}
			}
			else {
				LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " broadcasted an unreasonably stale block (mainchain height " << peer_height << ", expected >= " << our_height << ')');
				return false;
			}
		}
		else if (peer_height > our_height) {
			if (peer_height >= our_height + 2) {
				LOGWARN(3, "peer " << static_cast<char*>(m_addrString) << " is ahead on mainchain (height " << peer_height << ", your height " << our_height << "). Is your monerod stuck or lagging?");
			}
		}
		else {
			LOGINFO(4, "peer " << static_cast<char*>(m_addrString) << " is mining on an alternative mainchain tip (height " << peer_height << ")");
		}
	}

	block->m_wantBroadcast = true;

	m_lastBroadcastTimestamp = seconds_since_epoch();

	return handle_incoming_block_async(block, 1800);
}

bool P2PServer::P2PClient::on_peer_list_request(const uint8_t*)
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);
	server->check_event_loop_thread(__func__);

	Peer peers[PEER_LIST_RESPONSE_MAX_PEERS];
	uint32_t num_selected_peers = 0;

	const uint64_t cur_time = seconds_since_epoch();
	const bool first = (m_prevPeersSent == 0);

	// Rate limit peer list requests (send an empty response if the request comes too soon)
	if (first || (cur_time >= m_prevPeersSent + PEER_REQUEST_DELAY)) {
		m_prevPeersSent = cur_time;

		// Send every 4th peer on average, selected at random
		const uint32_t peers_to_send_target = std::min<uint32_t>(PEER_LIST_RESPONSE_MAX_PEERS, std::max<uint32_t>(1, server->m_numConnections / 4));
		uint32_t n = 0;

		for (P2PClient* client = static_cast<P2PClient*>(server->m_connectedClientsList->m_next); client != server->m_connectedClientsList; client = static_cast<P2PClient*>(client->m_next)) {
			if (!client->is_good() || (client->m_addr == m_addr) || (client->m_addressType == AddressType::DomainName)) {
				continue;
			}

			const Peer p{ client->isV6(), client->m_addr, client->m_listenPort, 0, 0 };
			++n;

			// Use https://en.wikipedia.org/wiki/Reservoir_sampling algorithm
			if (num_selected_peers < peers_to_send_target) {
				peers[num_selected_peers++] = p;
				continue;
			}

			uint64_t k;
			umul128(server->get_random64(), n, &k);

			if (k < peers_to_send_target) {
				peers[k] = p;
			}
		}
	}

	// Protocol version message:
	// - IPv4 address = 255.255.255.255
	// - port = 65535
	// - first 12 bytes of the 16-byte raw IP address are ignored by older clients if it's IPv4
	// - use first 8 bytes of the 16-byte raw IP address to send supported protocol version and p2pool version
	if (first) {
		LOGINFO(5, "sending protocol version " << (SUPPORTED_PROTOCOL_VERSION >> 16) << '.' << (SUPPORTED_PROTOCOL_VERSION & 0xFFFF)
			<< ", P2Pool version " << P2POOL_VERSION_MAJOR << '.' << P2POOL_VERSION_MINOR << '.' << P2POOL_VERSION_PATCH
			<< " to peer " << log::Gray() << static_cast<char*>(m_addrString));

		peers[0] = {};

		uint8_t* p = peers[0].m_addr.data;

		memcpy(p, &SUPPORTED_PROTOCOL_VERSION, sizeof(uint32_t));
		p += sizeof(uint32_t);

		memcpy(p, &P2POOL_VERSION, sizeof(uint32_t));
		p += sizeof(uint32_t);

		uint32_t t = static_cast<uint32_t>(SoftwareID::P2Pool);
		memcpy(p, &t, sizeof(uint32_t));
		p += sizeof(uint32_t);

		t = 0xFFFFFFFFU;
		memcpy(p, &t, sizeof(uint32_t));

		peers[0].m_port = 0xFFFF;

		if (num_selected_peers == 0) {
			num_selected_peers = 1;
		}
	}

	return server->send(this,
		[this, &peers, num_selected_peers](uint8_t* buf, size_t buf_size) -> size_t
		{
			LOGINFO(6, "sending PEER_LIST_RESPONSE to " << static_cast<char*>(m_addrString));

			if (buf_size < 2 + static_cast<size_t>(num_selected_peers) * 19) {
				return 0;
			}

			uint8_t* p = buf;

			*(p++) = static_cast<uint8_t>(MessageId::PEER_LIST_RESPONSE);
			*(p++) = static_cast<uint8_t>(num_selected_peers);

			// 19 bytes per peer
			for (uint32_t i = 0; i < num_selected_peers; ++i) {
				const Peer& peer = peers[i];
				*(p++) = peer.m_isV6 ? 1 : 0;

				memcpy(p, peer.m_addr.data, sizeof(peer.m_addr.data));
				p += sizeof(peer.m_addr.data);

				memcpy(p, &peer.m_port, 2);
				p += 2;
			}

			return p - buf;
		});
}

void P2PServer::P2PClient::on_peer_list_response(const uint8_t* buf)
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);
	const uint64_t cur_time = seconds_since_epoch();

	MutexLock lock(server->m_peerListLock);

	const uint32_t num_peers = *(buf++);
	for (uint32_t i = 0; i < num_peers; ++i) {
		bool is_v6 = *(buf++) != 0;

		raw_ip ip;
		memcpy(ip.data, buf, sizeof(ip.data));
		buf += sizeof(ip.data);

		int port = 0;
		memcpy(&port, buf, 2);
		buf += 2;

		if (ip.is_localhost() || (port == 0) || (port > 65535)) {
			continue;
		}

		// Treat IPv4-mapped addresses as regular IPv4 addresses
		// cppcheck-suppress uninitvar
		if (is_v6 && ip.is_ipv4_prefix()) {
			is_v6 = false;
		}

		// Don't allow private IPs in peer lists
		if (is_private_address(is_v6, ip)) {
			continue;
		}

		if (!is_v6) {
			const uint32_t b = ip.data[12];
			if ((b == 0) || (b == 127) || (b >= 224)) {
				// Ignore 0.0.0.0/8 (special-purpose range for "this network"), 224.0.0.0/3 (IP multicast and reserved ranges) and localhost

				// Check for protocol version message
				if ((read_unaligned(reinterpret_cast<uint32_t*>(ip.data + sizeof(raw_ip::ipv4_prefix))) == 0xFFFFFFFFU) && (port == 0xFFFF)) {
					const uint32_t version = read_unaligned(reinterpret_cast<uint32_t*>(ip.data));

					// Clients with different major protocol versions communicate using v1.0 protocol
					// to reduce backwards compatibility requirements for newer clients
					if ((version >> 16) != (SUPPORTED_PROTOCOL_VERSION >> 16)) {
						m_protocolVersion = PROTOCOL_VERSION_1_0;
					}
					else {
						// Don't allow version downgrades
						m_protocolVersion = std::max(m_protocolVersion, std::min(version, SUPPORTED_PROTOCOL_VERSION));
					}

					m_SoftwareVersion = read_unaligned(reinterpret_cast<uint32_t*>(ip.data + 4));
					const uint32_t id_value = read_unaligned(reinterpret_cast<uint32_t*>(ip.data + 8));
					m_SoftwareID = get_software_id(id_value);

					LOGINFO(5, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor()
						<< " supports protocol version " << (m_protocolVersion >> 16) << '.' << (m_protocolVersion & 0xFFFF)
						<< ", runs " << P2PClient::SoftwareDisplayName(m_SoftwareID, m_SoftwareVersion)
					);

					if (m_SoftwareID == SoftwareID::Unknown) {
						LOGWARN(4, "peer " << log::Gray() << static_cast<char*>(m_addrString) << log::NoColor()
							<< " runs an unknown software with id = " << log::Hex(id_value)
						);
					}

					// We know this peer's protocol version now. Send protocol-specific messages here.
					if ((m_protocolVersion >= PROTOCOL_VERSION_1_3) && !server->m_auxJobLastMessage.empty()) {
						if (static_cast<uint64_t>(time(nullptr)) < server->m_auxJobLastMessageTimestamp + AUX_JOB_TIMEOUT) {
							server->send_aux_job_donation(this, server->m_auxJobLastMessage.data(), static_cast<uint32_t>(server->m_auxJobLastMessage.size()));
						}
					}
				}
				continue;
			}

			// Fill in default bytes for IPv4 addresses
			memcpy(ip.data, raw_ip::ipv4_prefix, sizeof(raw_ip::ipv4_prefix));
		}

		bool already_added = false;
		for (Peer& p : server->m_peerList) {
			if (p.m_addr == ip) {
				already_added = true;
				p.m_lastSeen = cur_time;
				break;
			}
		}

		if (!already_added && (server->m_peerList.size() < MAX_PEER_LIST_SIZE) && !server->is_banned(is_v6, ip)) {
			Peer p{ is_v6, ip, port, 0, cur_time };
			p.normalize();
			server->m_peerList.push_back(p);
		}
	}
}

void P2PServer::P2PClient::on_block_notify(const uint8_t* buf)
{
	hash id;
	memcpy(id.h, buf, HASH_SIZE);

	m_broadcastedHashes[m_broadcastedHashesIndex++ % array_size(&P2PClient::m_broadcastedHashes)] = id;
	m_lastBroadcastTimestamp = seconds_since_epoch();

	P2PServer* server = static_cast<P2PServer*>(m_owner);

	// If we don't know about this block, request it from this peer. The peer can do it to speed up our initial sync, for example.
	const PoolBlock* block = server->find_block(id);
	if (block) {
		m_broadcastMaxHeight = std::max(m_broadcastMaxHeight, block->m_sidechainHeight);
	}
	else {
		LOGINFO(6, "Received an unknown block " << id << " in BLOCK_NOTIFY");

		if (m_blockPendingRequests.size() >= MAX_PENDING_BLOCK_REQUESTS) {
			LOGINFO(5, "Too many pending block requests, ignoring it");
			return;
		}

		const uint64_t id64 = hash64(id);

		// First check these two, then update them only after a successful send
		if (server->m_blockNotifyRequests.find(id64) != server->m_blockNotifyRequests.end()) {
			LOGINFO(6, "BLOCK_REQUEST for id = " << id << " was already sent");
			return;
		}

		if (server->m_missingBlockRequests.find(std::make_pair(m_peerId, id64)) != server->m_missingBlockRequests.end()) {
			LOGINFO(6, "BLOCK_REQUEST for id = " << id << " was already sent to this peer");
			return;
		}

		const bool result = server->send(this,
			[&id, this](uint8_t* buf, size_t buf_size) -> size_t
			{
				LOGINFO(5, "[on_block_notify] sending BLOCK_REQUEST for id = " << id << " to " << static_cast<char*>(m_addrString));

				if (buf_size < 1 + HASH_SIZE) {
					return 0;
				}

				uint8_t* p = buf;

				*(p++) = static_cast<uint8_t>(MessageId::BLOCK_REQUEST);

				memcpy(p, id.h, HASH_SIZE);
				p += HASH_SIZE;

				return p - buf;
			});

		if (result) {
			server->m_blockNotifyRequests.insert(id64);
			server->m_missingBlockRequests.emplace(m_peerId, id64);

			m_blockPendingRequests.push_back(id64);
		}
	}
}

bool P2PServer::P2PClient::on_aux_job_donation(const uint8_t* buf, uint32_t size)
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);

	// Ignore the same message coming from other peers
	if ((server->m_auxJobLastMessage.size() == size) && (memcmp(server->m_auxJobLastMessage.data(), buf, size) == 0)) {
		return true;
	}

	const time_t cur_time = time(nullptr);
	const uint64_t cur_time_steady = microseconds_since_epoch();

	// At least 0.5 seconds between messages from the same peer
	if (cur_time_steady < m_lastAuxJobMessage + 500'000) {
		LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " sent the next AUX_JOB_DONATION message too fast, ignoring");
		return true;
	}
	m_lastAuxJobMessage = cur_time_steady;

	// Layout of the message:
	//
	// 32 bytes           | Secondary public key
	// 8 bytes            | Secondary public key's expiration timestamp
	// 64 bytes           | Master key signature signing the above 40 bytes
	// (size - 168) bytes | Data
	// 64 bytes           | Secondary key signature signing the data

	constexpr uint32_t DATA_OFFSET = ED25519_PUBLIC_KEY_LEN + 8 + ED25519_SIGNATURE_LEN;
	constexpr uint32_t OVERHEAD = DATA_OFFSET + ED25519_SIGNATURE_LEN;
	constexpr uint32_t DATA_ENTRY_SIZE = HASH_SIZE * 2 + sizeof(difficulty_type);
	constexpr uint32_t MIN_DATA_SIZE = sizeof(uint64_t) + DATA_ENTRY_SIZE;

	// Ignore invalid or empty messages
	if (size < OVERHEAD + MIN_DATA_SIZE) {
		LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an invalid AUX_JOB_DONATION message (" << size << " < " << (OVERHEAD + MIN_DATA_SIZE) << ')');
		return false;
	}

	// Layout of the data:
	//
	// 8 bytes  | timestamp
	//
	// Next come one or multiple data entries:
	//
	// 32 bytes | aux_id
	// 32 bytes | aux_hash
	// 16 bytes | aux_diff

	const uint32_t data_size = size - OVERHEAD;

	const int64_t secondary_key_expiration_time = read_unaligned(reinterpret_cast<const int64_t*>(buf + ED25519_PUBLIC_KEY_LEN));

	// Ignore messages signed with an outdated secondary key
	if (cur_time >= secondary_key_expiration_time) {
		LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an AUX_JOB_DONATION message with an expired secondary key (" << cur_time << " >= " << secondary_key_expiration_time << ")");
		return true;
	}

	// Check secondary public key's signature
	uint8_t signature[ED25519_SIGNATURE_LEN];
	memcpy(signature, buf + ED25519_PUBLIC_KEY_LEN + 8, sizeof(signature));

	// Ignore messages with invalid signatures
	if (!ED25519_verify(buf, ED25519_PUBLIC_KEY_LEN + 8, signature, ED25519_MASTER_PUBLIC_KEY)) {
		LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an AUX_JOB_DONATION message with an invalid master key signature");
		return true;
	}

	const uint8_t* p = buf + DATA_OFFSET;
	const uint8_t* data_end = p + data_size;

	memcpy(signature, data_end, sizeof(signature));

	uint8_t secondary_public_key[ED25519_PUBLIC_KEY_LEN];
	memcpy(secondary_public_key, buf, sizeof(secondary_public_key));

	// Ignore messages with invalid signatures
	if (!ED25519_verify(p, data_size, signature, secondary_public_key)) {
		LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an AUX_JOB_DONATION message with an invalid secondary key signature");
		return true;
	}

	const int64_t data_timestamp = read_unaligned(reinterpret_cast<const int64_t*>(p));
	p += sizeof(int64_t);

	// Ignore outdated messages
	if (data_timestamp > std::numeric_limits<int64_t>::max() - AUX_JOB_TIMEOUT) {
		LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an invalid AUX_JOB_DONATION message (timestamp = " << data_timestamp << ')');
		return false;
	}

	if (cur_time >= data_timestamp + AUX_JOB_TIMEOUT) {
		LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an outdated AUX_JOB_DONATION message ("  << cur_time << " >= " << data_timestamp << " + " << static_cast<int>(AUX_JOB_TIMEOUT) << ')');
		return true;
	}

	if ((data_end - p) % DATA_ENTRY_SIZE) {
		LOGWARN(4, "peer " << static_cast<char*>(m_addrString) << " sent an invalid AUX_JOB_DONATION message (" << (data_end - p) << " is not a multiple of " << DATA_ENTRY_SIZE << ')');
		return false;
	}

	hash digest;
	SHA256(buf, size, digest.h);

	// Ignore repeated old messages
	if (!server->m_auxJobMessages.emplace(hash64(digest), data_timestamp).second) {
		LOGWARN(5, "peer " << static_cast<char*>(m_addrString) << " sent an old AUX_JOB_DONATION message (" << (cur_time - data_timestamp) << " seconds old)");
		return true;
	}

#if defined(WITH_MERGE_MINING_DONATION)
	const uint32_t N = static_cast<uint32_t>(data_end - p) / DATA_ENTRY_SIZE;

	std::vector<IMergeMiningClient::ChainParameters> chain_params_vec(N);

	for (uint32_t i = 0; i < N; ++i) {
		IMergeMiningClient::ChainParameters& chain_params = chain_params_vec[i];

		memcpy(chain_params.aux_id.h, p, HASH_SIZE);
		p += HASH_SIZE;

		memcpy(chain_params.aux_hash.h, p, HASH_SIZE);
		p += HASH_SIZE;

		chain_params.aux_diff.lo = read_unaligned(reinterpret_cast<const uint64_t*>(p));
		p += sizeof(uint64_t);

		chain_params.aux_diff.hi = read_unaligned(reinterpret_cast<const uint64_t*>(p));
		p += sizeof(uint64_t);
	}

	server->m_pool->set_aux_job_donation(chain_params_vec);
#endif

	server->broadcast_aux_job_donation(buf, size, data_timestamp, this, true);
	return true;
}

bool P2PServer::P2PClient::on_monero_block_broadcast(const uint8_t* buf, uint32_t size)
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);

	if (size < sizeof(MoneroBlockBroadcastHeader)) {
		LOGWARN(3, "Invalid MONERO_BLOCK_BROADCAST size: " << size);
		return false;
	}

	const uint8_t* buf0 = buf;
	uint32_t size0 = size;

	MoneroBlockBroadcastHeader data;
	memcpy(&data, buf, sizeof(data));

	buf += sizeof(data);
	size -= sizeof(data);

	const uint64_t header_and_miner_tx_size = static_cast<uint64_t>(data.header_size) + data.miner_tx_size;

	if ((data.header_size < 43) || (data.header_size > 128) || (data.miner_tx_size < 64) || (header_and_miner_tx_size >= size)) {
		LOGWARN(3, "Invalid MONERO_BLOCK_BROADCAST header: " << data.header_size << ", " << data.miner_tx_size << ", " << size);
		return false;
	}

	const bool is_fcmp_pp = (buf[0] >= HARDFORK_VERSION_FCMP_PP);
	const uint32_t fcmp_pp_size = is_fcmp_pp ? (1 + HASH_SIZE) : 0;

	uint32_t num_transactions;
	const uint8_t* tx_hashes = readVarint(buf + header_and_miner_tx_size, buf + size, num_transactions);
	if (!tx_hashes) {
		LOGWARN(3, "Invalid MONERO_BLOCK_BROADCAST: tx_hashes not found");
		return false;
	}

	const uint32_t tx_hashes_offset = static_cast<uint32_t>(tx_hashes - buf);

	if ((num_transactions >= server->max_block_size() / HASH_SIZE) || (num_transactions * HASH_SIZE + fcmp_pp_size != size - tx_hashes_offset)) {
		LOGWARN(3, "Invalid MONERO_BLOCK_BROADCAST: invalid number of transactions " << num_transactions);
		return false;
	}

	if (is_fcmp_pp) {
		const uint8_t n_tree_layers = tx_hashes[num_transactions * HASH_SIZE];

		if (n_tree_layers > FCMP_PLUS_PLUS_MAX_LAYERS) {
			LOGWARN(3, "Invalid MONERO_BLOCK_BROADCAST: invalid number of FCMP++ tree layers " << n_tree_layers);
			return false;
		}
	}

	if (buf[data.header_size] != TX_VERSION) {
		LOGWARN(3, "Invalid MONERO_BLOCK_BROADCAST: TX_VERSION byte not found");
		return false;
	}

	uint64_t unlock_height;
	if (!readVarint(buf + data.header_size + 1, buf + header_and_miner_tx_size, unlock_height)) {
		LOGWARN(3, "Invalid MONERO_BLOCK_BROADCAST: unlock_height not found");
		return false;
	}

	if (buf[header_and_miner_tx_size - 1] != 0) {
		LOGWARN(6, "Invalid MONERO_BLOCK_BROADCAST: base RCT byte is not 0");
		return true;
	}

	p2pool* pool = server->m_pool;

	// Ignore blocks which already unlocked
	const MinerData miner_data = pool->miner_data();
	const uint64_t cur_height = miner_data.height;

	if ((unlock_height < cur_height) || (unlock_height < MINER_REWARD_UNLOCK_TIME)) {
		LOGINFO(5, "Outdated MONERO_BLOCK_BROADCAST: unlock_height = " << unlock_height << ", current height = " << cur_height << " - ignored");
		return true;
	}

	const uint64_t height = unlock_height - MINER_REWARD_UNLOCK_TIME;
	LOGINFO(6, "on_monero_block_broadcast: height = " << height);

	if (server->m_pendingMoneroBlockBroadcasts.size() >= MAX_PENDING_MONERO_BLOCK_BROADCASTS) {
		LOGWARN(6, "Too many pending Monero block broadcasts, ignoring this one");
		return true;
	}

	hash seed;
	if (!pool->get_seed(height, seed)) {
		LOGWARN(5, "MONERO_BLOCK_BROADCAST: couldn't get seed for height " << height);
		return true;
	}

	SHA256(buf, size, m_lastMoneroBlockBroadcastDigest.h);

	// Ignore repeated old messages
	if (!server->store_monero_block_broadcast(m_lastMoneroBlockBroadcastDigest)) {
		LOGINFO(6, "Repeated MONERO_BLOCK_BROADCAST - ignored");
		return true;
	}

	difficulty_type diff;
	if (!pool->get_difficulty_at_height(height, diff)) {
		LOGWARN(3, "MONERO_BLOCK_BROADCAST: couldn't get difficulty at height " << height);
		diff = miner_data.difficulty;
	}

	// Use 90% of this height's difficulty to account for possible altchain deviations
	diff -= diff / 10;

	MoneroBlockBroadcastWork* work = new MoneroBlockBroadcastWork{
		{},
		server,
		this,
		m_resetCounter.load(),
		isV6(),
		m_addr,
		pool->hasher(),
		m_lastMoneroBlockBroadcastDigest,
		height,
		seed,
		diff,
		{ buf0, buf0 + size0 },
		num_transactions,
		tx_hashes_offset,
		false,
		false
	};

	work->req.data = work;

	server->m_pendingMoneroBlockBroadcasts.push_back(work);

	// If there were no pending monero broadcast checks, run monero_block_broadcast_work_cb in background
	// monero_block_broadcast_after_work_cb will pick the remaining monero broadcast checks
	if (server->m_pendingMoneroBlockBroadcasts.size() == 1) {
		// It doesn't need to store the actual work pointer because it will be passed through uv_queue_work
		// This makes shutdown cleanup safe
		server->m_pendingMoneroBlockBroadcasts.back() = nullptr;

		const int err = uv_queue_work(&server->m_loop, &work->req, monero_block_broadcast_work_cb, monero_block_broadcast_after_work_cb);

		if (err) {
			LOGERR(1, "on_monero_block_broadcast: uv_queue_work failed, error " << uv_err_name(err));
			server->forget_monero_block_broadcast(m_lastMoneroBlockBroadcastDigest);
			server->m_pendingMoneroBlockBroadcasts.pop_back();
			delete work;
		}
	}

	return true;
}

void P2PServer::monero_block_broadcast_work_cb(uv_work_t* req)
{
	BACKGROUND_JOB_START(P2PServer::on_monero_block_broadcast);

	MoneroBlockBroadcastWork* work = reinterpret_cast<MoneroBlockBroadcastWork*>(req->data);

	if (work->server->is_banned(work->is_v6, work->addr) || work->client->is_gone(work->reset_counter)) {
		work->server->forget_monero_block_broadcast(work->digest);
		return;
	}

	const uint8_t* buf = work->message.data();

	MoneroBlockBroadcastHeader data;
	memcpy(&data, buf, sizeof(data));

	buf += sizeof(data);

	hash hashes[3] = { {}, keccak_0x00, {} };

	// "miner_tx_size - 1" because the last byte is 0x00 (base rct data), it goes into the second hash
	keccak(buf + data.header_size, static_cast<int>(data.miner_tx_size) - 1, hashes[0].h);

	const uint32_t prefix_hashes = (buf[0] >= HARDFORK_VERSION_FCMP_PP) ? 3 : 1;

	std::vector<hash> transactions(work->num_transactions + prefix_hashes);
	keccak(reinterpret_cast<uint8_t*>(hashes), sizeof(hashes), transactions[0].h);

	if (prefix_hashes > 1) {
		const uint8_t* fcmp_pp_data = buf + work->tx_hashes_offset + work->num_transactions * HASH_SIZE;

		transactions[1].h[0] = fcmp_pp_data[0];
		memcpy(transactions[2].h, fcmp_pp_data + 1, HASH_SIZE);
	}

	if (work->num_transactions > 0) {
		memcpy(transactions.data() + prefix_hashes, buf + work->tx_hashes_offset, work->num_transactions * HASH_SIZE);
	}

	root_hash root;
	merkle_hash(transactions, root);

	std::vector<uint8_t> blob;
	blob.reserve(data.header_size + HASH_SIZE + 2);

	blob.insert(blob.end(), buf, buf + data.header_size);
	blob.insert(blob.end(), root.h, root.h + HASH_SIZE);
	writeVarint(work->num_transactions + 1, blob);

	hash pow_hash;
	if (!work->hasher->calculate(blob.data(), blob.size(), work->height, work->seed, pow_hash, false, RandomX_Hasher_Base::VM_LANE_MONERO)) {
		LOGWARN(3, "Invalid MONERO_BLOCK_BROADCAST: failed to calculate PoW hash for height = " << work->height);
		work->pow_check_failed = true;
		return;
	}

	if (!work->diff.check_pow(pow_hash)) {
		LOGWARN(3, "Invalid MONERO_BLOCK_BROADCAST: diff check failed for height = " << work->height << ", PoW hash = " << pow_hash);
		work->pow_check_failed = true;
		return;
	}

	LOGINFO(6, "on_monero_block_broadcast: PoW check passed for height = " << work->height);
	work->pow_check_passed = true;
};

void P2PServer::monero_block_broadcast_after_work_cb(uv_work_t* req, int /*status*/)
{
	MoneroBlockBroadcastWork* work = reinterpret_cast<MoneroBlockBroadcastWork*>(req->data);
	P2PServer* server = work->server;

	if (work->pow_check_passed) {
		const uint8_t* buf0 = work->message.data();
		const uint32_t size0 = static_cast<uint32_t>(work->message.size());

		const uint8_t* buf = buf0 + sizeof(MoneroBlockBroadcastHeader);
		const uint32_t size = static_cast<uint32_t>(size0 - sizeof(MoneroBlockBroadcastHeader));

		const P2PClient* client = work->client;
		if (client->is_gone(work->reset_counter)) {
			client = nullptr;
		}

		server->broadcast_monero_block(buf0, size0, client, true);

		std::string request;
		request.reserve(size * 2 + 128);

		request.append("{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"submit_block\",\"params\":[\"");

		for (size_t i = 0; i < size; ++i) {
			request.append(1, "0123456789abcdef"[buf[i] >> 4]);
			request.append(1, "0123456789abcdef"[buf[i] & 15]);
		}

		request.append("\"]}");

		server->m_MoneroBlocksToSubmit.emplace_back(std::move(request));

		// Kick the JSON RPC request loop only when the first request arrives
		// The other requests will be queued and submit_monero_blocks() will process them one by one
		if (server->m_MoneroBlocksToSubmit.size() == 1) {
			server->submit_monero_blocks();
		}
	}
	else if (work->pow_check_failed && !server->is_banned(work->is_v6, work->addr)) {
		P2PClient* client = work->client;

		if (!client->is_gone(work->reset_counter)) {
			client->close();
			LOGWARN(3, "peer " << static_cast<const char*>(client->m_addrString) << " banned for " << DEFAULT_BAN_TIME << " seconds");
		}
		else {
			LOGWARN(3, work->addr << " banned for " << DEFAULT_BAN_TIME << " seconds");
		}

		server->ban(work->is_v6, work->addr, DEFAULT_BAN_TIME);
		server->remove_peer_from_list(work->addr);
	}

	delete work;

	MoneroBlockBroadcastWork* next_work = nullptr;

	if (!server->m_pendingMoneroBlockBroadcasts.empty()) {
		server->m_pendingMoneroBlockBroadcasts.pop_front();

		if (!server->m_pendingMoneroBlockBroadcasts.empty()) {
			next_work = server->m_pendingMoneroBlockBroadcasts.front();
			server->m_pendingMoneroBlockBroadcasts.front() = nullptr;
		}
	}

	if (next_work) {
		const int err = uv_queue_work(&server->m_loop, &next_work->req, monero_block_broadcast_work_cb, monero_block_broadcast_after_work_cb);

		if (err) {
			LOGERR(1, "on_monero_block_broadcast: uv_queue_work failed, error " << uv_err_name(err));

			// If uv_queue_work failed, we can't do much here.
			// MONERO_BLOCK_BROADCAST messages are "best effort", not obligatory
			// Just clear the queue and forget all blocks there because we can't uv_queue_work() it now
			server->forget_monero_block_broadcast(next_work->digest);
			delete next_work;

			for (MoneroBlockBroadcastWork* w : server->m_pendingMoneroBlockBroadcasts) {
				if (w) {
					server->forget_monero_block_broadcast(w->digest);
					delete w;
				}
			}
			server->m_pendingMoneroBlockBroadcasts.clear();
		}
	}

	BACKGROUND_JOB_STOP(P2PServer::on_monero_block_broadcast);
};

bool P2PServer::P2PClient::handle_incoming_block_async(const PoolBlock* block, uint64_t max_time_delta)
{
	P2PServer* server = static_cast<P2PServer*>(m_owner);
	SideChain& side_chain = server->m_pool->side_chain();

	// Apply the age limit to requested and cached blocks as well, including during initial sync.
	const uint64_t mainchain_height = server->m_pool->miner_data().height;

	if (side_chain.is_block_too_old(block->m_txinGenHeight, mainchain_height)) {
		LOGINFO(4, "ignoring old block " << block->m_sidechainId << " (mainchain height " << block->m_txinGenHeight << ", current height " << mainchain_height << ')');
		return true;
	}

	// Limit system clock difference between connected peers
	// Check only new blocks (not added to side_chain yet)
	if (max_time_delta && !side_chain.find_block(block->m_sidechainId)) {
		static hash prev_checked_blocks[2];
		const bool is_new = (block->m_sidechainId != prev_checked_blocks[0]) && (block->m_sidechainId != prev_checked_blocks[1]);
		if (is_new) {
			prev_checked_blocks[1] = prev_checked_blocks[0];
			prev_checked_blocks[0] = block->m_sidechainId;
		}

		const uint64_t t = time(nullptr);
		const uint32_t failed = ((block->m_timestamp + max_time_delta < t) || (block->m_timestamp > t + max_time_delta)) ? 1 : 0;

		static uint64_t failed_history = 0;
		if (is_new) {
			failed_history = (failed_history << 1) | failed;
		}

		if (failed) {
#ifndef P2POOL_LOG_DISABLE
			if (is_new && (log::GLOBAL_LOG_LEVEL.load(std::memory_order_relaxed) > 0)) {
				static uint64_t last_shown_warning_timestamp = 0;

				// Don't show warnings more than once per minute
				if (t >= last_shown_warning_timestamp + 60) {
					last_shown_warning_timestamp = t;

					uint64_t dt;
					const char* direction;

					if (block->m_timestamp > t) {
						dt = block->m_timestamp - t;
						direction = "ahead";
					}
					else {
						dt = t - block->m_timestamp;
						direction = "behind";
					}

					LOGWARN(4, "peer " << static_cast<char*>(m_addrString)
						<< " sent a block " << block->m_sidechainId << " (mined by " << block->m_minerWallet << ") with an invalid timestamp " << block->m_timestamp
						<< " (" << dt << " seconds " << direction << ')');

					uint32_t failed_checks = 0;

					for (uint64_t k = 1; k != 0; k <<= 1) {
						if (failed_history & k) {
							++failed_checks;
						}
					}

					if (failed_checks > 60) {
						LOGWARN(1, "Your system clock might be invalid, or someone might be broadcasting invalid blocks: " << failed_checks << " of 64 last blocks were rejected due to high timestamp diff");
					}
				}
			}
#endif
			return true;
		}
	}

	if (side_chain.incoming_block_seen(*block)) {
		LOGINFO(6, "block " << block->m_sidechainId << " (nonce " << block->m_nonce << ", extra_nonce " << block->m_extraNonce << ") was received before, skipping it");
		return true;
	}

	struct Work
	{
		uv_work_t req = {};
		PoolBlock block;
		P2PClient* client = nullptr;
		P2PServer* server = nullptr;
		uint32_t client_reset_counter = 0;
		bool client_isV6 = false;
		raw_ip client_ip;
		std::vector<hash> missing_blocks;
		bool result = false;
	};

	Work* work = new Work{ {}, *block, this, server, m_resetCounter.load(), isV6(), m_addr, {}, true };
	work->req.data = work;

	const int err = uv_queue_work(&server->m_loop, &work->req,
		[](uv_work_t* req)
		{
			BACKGROUND_JOB_START(P2PServer::handle_incoming_block_async);
			Work* work = reinterpret_cast<Work*>(req->data);

			const bool banned = work->server->is_banned(work->client_isV6, work->client_ip);

			if (banned || work->client->is_gone(work->client_reset_counter)) {
				LOGWARN(4, "block " << work->block.m_sidechainId << " (height = " << work->block.m_sidechainHeight << ") from " <<
							work->client_ip << " was not processed because the peer is " << (banned ? "banned" : "gone"));

				work->server->m_pool->side_chain().forget_incoming_block(work->block);
				return;
			}

			work->client->handle_incoming_block(work->server->m_pool, work->block, work->missing_blocks, work->result);
		},
		[](uv_work_t* req, int /*status*/)
		{
			Work* work = reinterpret_cast<Work*>(req->data);
			work->client->post_handle_incoming_block(work->server->m_pool, work->block, work->client_reset_counter, work->client_isV6, work->client_ip, work->missing_blocks, work->result);
			delete work;
			BACKGROUND_JOB_STOP(P2PServer::handle_incoming_block_async);
		});

	if (err != 0) {
		LOGERR(1, "handle_incoming_block_async: uv_queue_work failed, error " << uv_err_name(err));
		side_chain.forget_incoming_block(*block);
		delete work;
		return false;
	}

	return true;
}

void P2PServer::P2PClient::handle_incoming_block(p2pool* pool, PoolBlock& block, std::vector<hash>& missing_blocks, bool& result)
{
	result = pool->side_chain().add_external_block(block, missing_blocks);
}

void P2PServer::P2PClient::post_handle_incoming_block(p2pool* pool, const PoolBlock& block, const uint32_t reset_counter, bool is_v6, const raw_ip& addr, std::vector<hash>& missing_blocks, const bool result)
{
	const bool gone = is_gone(reset_counter);

	if (!result) {
		// Client sent bad data, disconnect and ban it
		if (!gone) {
			close();
			LOGWARN(3, "peer " << static_cast<char*>(m_addrString) << " banned for " << DEFAULT_BAN_TIME << " seconds");
		}
		else {
			LOGWARN(3, addr << " banned for " << DEFAULT_BAN_TIME << " seconds");
		}

		P2PServer* server = pool->p2p_server();
		server->ban(is_v6, addr, DEFAULT_BAN_TIME);
		server->remove_peer_from_list(addr);

		// Don't send any requests to a peer which we just banned
		return;
	}

	// We might have been disconnected while side_chain was adding the block
	// In this case we can't send BLOCK_REQUEST messages on this connection anymore
	if (gone) {
		return;
	}

	if (missing_blocks.empty()) {
		return;
	}

	P2PServer* server = static_cast<P2PServer*>(m_owner);

	// If the initial sync is not finished yet, try to ask the fastest peer instead
	if (!server->m_pool->side_chain().precalcFinished()) {
		P2PClient* c = server->m_fastestPeer;
		if (c && (c != this) && (c->m_broadcastMaxHeight >= block.m_sidechainHeight)) {
			LOGINFO(5, "peer " << static_cast<char*>(c->m_addrString) << " is faster, sending BLOCK_REQUEST to it instead");
			c->post_handle_incoming_block(pool, block, c->m_resetCounter.load(), c->isV6(), c->m_addr, missing_blocks, true);
			return;
		}
	}

	ReadLock lock(server->m_cachedBlocksLock);

	for (const hash& id : missing_blocks) {
		if (server->m_cachedBlocks) {
			auto it = server->m_cachedBlocks->find(id);
			if (it != server->m_cachedBlocks->end()) {
				LOGINFO(5, "using cached block for id = " << id);
				if (!handle_incoming_block_async(it->second)) {
					LOGERR(5, "post_handle_incoming_block: handle_incoming_block_async failed");
				}
				continue;
			}
		}

		if (m_blockPendingRequests.size() >= MAX_PENDING_BLOCK_REQUESTS) {
			// Too many pending requests to this peer
			// download_missing_blocks will take care of the rest
			break;
		}

		auto it = server->m_missingBlockRequests.emplace(m_peerId, hash64(id));
		if (!it.second) {
			continue;
		}

		const bool send_result = server->send(this,
			[this, &id](uint8_t* buf, size_t buf_size) -> size_t
			{
				LOGINFO(5, "[post_handle_incoming_block] sending BLOCK_REQUEST for id = " << id << " to " << static_cast<char*>(m_addrString));

				if (buf_size < 1 + HASH_SIZE) {
					return 0;
				}

				uint8_t* p = buf;

				*(p++) = static_cast<uint8_t>(MessageId::BLOCK_REQUEST);

				memcpy(p, id.h, HASH_SIZE);
				p += HASH_SIZE;

				return p - buf;
			});

		if (!send_result) {
			server->m_missingBlockRequests.erase(it.first);
			return;
		}

		m_blockPendingRequests.push_back(hash64(id));
	}
}

template<> struct log::Stream::Entry<P2PServer::P2PClient::SoftwareDisplayName>
{
	static NOINLINE void put(P2PServer::P2PClient::SoftwareDisplayName value, Stream* wrapper)
	{
		switch (value.m_id) {
		case SoftwareID::P2Pool:
		case SoftwareID::GoObserver:
			if (value.m_id == SoftwareID::P2Pool) {
				*wrapper << "P2Pool v";
			}
			else {
				*wrapper << "GoObserver v";
			}

			if (value.m_version <= 0x3000A) {
				// Encoding for versions <= 3.10
				*wrapper << (value.m_version >> 16) << '.' << (value.m_version & 0xFFFF);
			}
			else {
				// Encoding for versions > 3.10
				*wrapper << (value.m_version >> 16) << '.' << ((value.m_version >> 8) & 0xFF);
				if (value.m_version & 0xFF) {
					*wrapper << '.' << (value.m_version & 0xFF);
				}
			}

			break;

		default:
			*wrapper << "Unknown v" << (value.m_version >> 16) << '.' << (value.m_version & 0xFFFF);
			break;
		}
	}
};

} // namespace p2pool
