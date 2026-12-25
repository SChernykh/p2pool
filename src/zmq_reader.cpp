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
#include "zmq_reader.h"
#include "json_parsers.h"
#include "rapidjson_wrapper.h"

LOG_CATEGORY(ZMQReader)

namespace p2pool {

ZMQReader::ZMQReader(const std::string& address, uint32_t zmq_port, const std::string& proxy, MinerCallbackHandler* handler)
	: m_zmqPort(zmq_port)
	, m_proxy(proxy)
	, m_handler(handler)
	, m_minerData()
	, m_chainmainData()
{
	if (!m_proxy.empty() && is_private_address(address)) {
		LOGINFO(5, "not using proxy to connect to " << log::Gray() << address);
		m_proxy.clear();
	}

	const bool is_v6 = address.find_first_of(':') != std::string::npos;
	const char* left_bracket = (is_v6 && (address.front() != '[')) ? "[" : "";
	const char* right_bracket = (is_v6 && (address.back() != ']')) ? "]" : "";

	if (is_v6) {
		m_publisher.set(zmq::sockopt::ipv6, 1);
		m_subscriber.set(zmq::sockopt::ipv6, 1);
	}

	char addr_buf[320] = {};

	std::random_device rd;
	std::mt19937_64 rng(rd());

	for (uint32_t i = 0; i < 100; ++i) {
		const uint32_t port = 49152 + (rng() % 16384);

		try {
			log::Stream s(addr_buf);
			s << (is_v6 ? "tcp://[::1]:" : "tcp://127.0.0.1:") << port << '\0';
			m_publisher.bind(addr_buf);
			m_publisherPort = static_cast<uint16_t>(port);
			break;
		}
		catch (const std::exception& e) {
			LOGWARN(1, "failed to bind port " << port << " for ZMQ publisher, error " << e.what());
			std::this_thread::sleep_for(std::chrono::milliseconds(100));
		}
	}

	if (!m_publisherPort) {
		LOGERR(1, "failed to bind ZMQ publisher port, aborting");
		throw zmq::error_t(EFSM);
	}

	std::string addr(addr_buf);
	LOGINFO(5, "listening on " << addr << " for internal communications");

	m_subscriber.set(zmq::sockopt::connect_timeout, 1000);
	m_subscriber.set(zmq::sockopt::handshake_ivl, 1000);
	m_subscriber.set(zmq::sockopt::maxmsgsize, static_cast<int64_t>(32 * 1024 * 1024));

	if (!connect(addr, false)) {
		throw zmq::error_t(EFSM);
	}

	if (!m_proxy.empty()) {
		m_subscriber.set(zmq::sockopt::socks_proxy, zmq::const_buffer(m_proxy.c_str(), m_proxy.length()));
	}

	log::Stream s(addr_buf);
	s << "tcp://" << left_bracket << address << right_bracket << ':' << m_zmqPort << '\0';
	addr.assign(addr_buf);

	if (!connect(addr, true)) {
		throw zmq::error_t(EFSM);
	}
	m_address = std::move(addr);

	m_subscriber.set(zmq::sockopt::socks_proxy, zmq::const_buffer());

	m_subscriber.set(zmq::sockopt::subscribe, "json-full-chain_main");
	m_subscriber.set(zmq::sockopt::subscribe, "json-full-miner_data");
	m_subscriber.set(zmq::sockopt::subscribe, "json-minimal-txpool_add");

	m_workerThreadRunning = true;

	const int err = uv_thread_create(&m_worker, run_wrapper, this);
	if (err) {
		m_workerThreadRunning = false;
		LOGERR(1, "failed to start ZMQ worker thread, error " << uv_err_name(err));
		throw zmq::error_t(EMTHREAD);
	}
}

ZMQReader::~ZMQReader()
{
	LOGINFO(1, "stopping");

	stop();
	uv_thread_join(&m_worker);
}

ZMQReader::StoppedMsg::~StoppedMsg()
{
	LOGINFO(1, "stopped");
}

void ZMQReader::stop()
{
	if (m_stopped.exchange(true)) {
		return;
	}

	try {
		static constexpr char dummy_msg[] = "json-minimal-txpool_add:[]";
		m_publisher.send(zmq::const_buffer(dummy_msg, sizeof(dummy_msg) - 1));
	}
	catch (const std::exception& e) {
		LOGERR(1, "exception " << e.what());
	}
}

void ZMQReader::monitor_thread(void* arg)
{
	LOGINFO(1, "monitor thread ready");

	set_thread_name("ZMQ monitor");

	ZMQReader* r = reinterpret_cast<ZMQReader*>(arg);

	do {} while (!r->m_stopped && r->m_monitor->m_connected && r->m_monitor->check_event(-1));

	// If not connected anymore, shut down ZMQReader entirely
	r->stop();

	LOGINFO(1, "monitor thread stopped");
}

void ZMQReader::run_wrapper(void* arg)
{
	reinterpret_cast<ZMQReader*>(arg)->run();
	LOGINFO(1, "worker thread stopped");
}

void ZMQReader::run()
{
	ON_SCOPE_LEAVE([this]() { m_workerThreadRunning = false; });

	set_thread_name("ZMQ worker");

	zmq_msg_t message = {};

	try {
		int rc = zmq_msg_init(&message);
		if (rc != 0) {
			throw zmq::error_t(errno);
		}

		const int err = uv_thread_create(&m_monitorThread, monitor_thread, this);
		if (err) {
			LOGERR(1, "failed to start ZMQ monitor thread, error " << uv_err_name(err));
			throw zmq::error_t(EMTHREAD);
		}

		ON_SCOPE_LEAVE([this]() {
			m_monitor->abort();
			uv_thread_join(&m_monitorThread);
		});

		LOGINFO(1, "worker thread ready");

		do {
			rc = zmq_msg_recv(&message, m_subscriber, 0);
			if (rc < 0) {
				throw zmq::error_t(errno);
			}

			if (m_stopped) {
				break;
			}

			parse(reinterpret_cast<char*>(zmq_msg_data(&message)), zmq_msg_size(&message));
		} while (true);
	}
	catch (const std::exception& e) {
		LOGERR(1, "exception " << e.what());
	}

	zmq_msg_close(&message);
}

void ZMQReader::Monitor::on_event_connected(const zmq_event_t&, const char* address)
{
	LOGINFO(1, "connected to " << address);
	m_connected = true;
}

void ZMQReader::Monitor::on_event_disconnected(const zmq_event_t&, const char* address)
{
	LOGERR(1, "disconnected from " << address);
	m_connected = false;
}

bool ZMQReader::connect(const std::string& address, bool keep_monitor)
{
	static std::atomic<uint64_t> id = 0;

	if (!id) {
		std::random_device rd;
		id = (static_cast<uint64_t>(rd() & 0x7FFFFFFFUL) << 32) | static_cast<uint32_t>(rd());
	}

	char buf[64];
	// cppcheck-suppress uninitvar
	log::Stream s(buf);
	s << "inproc://p2pool-connect-mon-" << id.fetch_add(1) << '\0';

	using namespace std::chrono;
	const auto start_time = steady_clock::now();

	std::unique_ptr<Monitor> monitor(new Monitor());
	monitor->init(m_subscriber, buf);
	m_subscriber.connect(address);

	const int timeout_ms = m_proxy.empty() ? 1000 : 5000;

	while (!monitor->m_connected && monitor->check_event(timeout_ms)) {
		if (monitor->m_connected) {
			break;
		}
		if (duration_cast<milliseconds>(steady_clock::now() - start_time).count() >= timeout_ms) {
			LOGERR(1, "failed to connect to " << address);
			return false;
		}
	}

	if (!monitor->m_connected) {
		LOGERR(1, "failed to connect to " << address);
		return false;
	}

	if (keep_monitor) {
		m_monitor = std::move(monitor);
	}

	return true;
}

static bool writeHex(const rapidjson::Value& value, const char* name, size_t size, std::vector<uint8_t>& blob)
{
	const auto member = value.FindMember(name);

	if ((member == value.MemberEnd()) || !member->value.IsString()) {
		LOGWARN(3, "construct_monero_block_blob: " << name << " not found or is not a string");
		return false;
	}

	if (member->value.GetStringLength() != size * 2) {
		LOGWARN(3, "construct_monero_block_blob: " << name << " has wrong length");
		return false;
	}

	const char* s = member->value.GetString();

	for (size_t i = 0; i < size; ++i) {
		uint8_t d[2];

		if (!from_hex(s[i * 2], d[0]) || !from_hex(s[i * 2 + 1], d[1])) {
			LOGWARN(3, "construct_monero_block_blob: invalid " << name);
			return false;
		}

		blob.push_back(static_cast<uint8_t>((d[0] << 4) | d[1]));
	}

	return true;
}

static std::vector<uint8_t> construct_monero_block_blob(rapidjson::Value* value, std::vector<hash>& out_transaction_hashes)
{
	out_transaction_hashes.clear();

	std::vector<uint8_t> empty_blob;

#define X(type, name) type name; if (!parseValue(*value, #name, name)) return empty_blob;

	X(uint8_t, major_version);
	X(uint8_t, minor_version);
	X(uint64_t, timestamp);
	X(std::string, prev_id);
	X(uint32_t, nonce);

#undef X

	auto miner_tx = value->FindMember("miner_tx");

	if ((miner_tx == value->MemberEnd()) || !miner_tx->value.IsObject()) {
		LOGWARN(3, "construct_monero_block_blob: miner_tx not found or is not an object");
		return empty_blob;
	}

	uint8_t version;
	if (!parseValue(miner_tx->value, "version", version)) {
		LOGWARN(3, "construct_monero_block_blob: version not found");
		return empty_blob;
	}

	uint64_t unlock_height;
	if (!parseValue(miner_tx->value, "unlock_time", unlock_height)) {
		LOGWARN(3, "construct_monero_block_blob: unlock_time not found");
		return empty_blob;
	}

	if (unlock_height < MINER_REWARD_UNLOCK_TIME) {
		LOGWARN(3, "construct_monero_block_blob: invalid unlock_height " << unlock_height);
		return empty_blob;
	}

	std::string extra;
	if (!parseValue(miner_tx->value, "extra", extra)) {
		LOGWARN(3, "construct_monero_block_blob: extra not found");
		return empty_blob;
	}

	auto outputs = miner_tx->value.FindMember("outputs");

	if ((outputs == miner_tx->value.MemberEnd()) || !outputs->value.IsArray()) {
		LOGWARN(3, "construct_monero_block_blob: outputs not found or is not an array");
		return empty_blob;
	}

	auto tx_hashes = value->FindMember("tx_hashes");

	if ((tx_hashes == value->MemberEnd()) || !tx_hashes->value.IsArray()) {
		LOGWARN(3, "construct_monero_block_blob: tx_hashes not found or is not an array");
		return empty_blob;
	}

	if (tx_hashes->value.GetArray().Size() > 65536) {
		LOGWARN(3, "construct_monero_block_blob: tx_hashes is too big (" << tx_hashes->value.GetArray().Size() << ')');
		return empty_blob;
	}

	std::vector<uint8_t> blob;
	blob.reserve(16384);

	blob.push_back(major_version);
	writeVarint(minor_version, blob);

	writeVarint(timestamp, blob);

	hash h;
	if (!from_hex(prev_id.c_str(), prev_id.length(), h)) {
		LOGWARN(3, "construct_monero_block_blob: invalid prev_id " << prev_id);
		return empty_blob;
	}

	blob.insert(blob.end(), h.h, h.h + HASH_SIZE);
	blob.insert(blob.end(), reinterpret_cast<const uint8_t*>(&nonce), reinterpret_cast<const uint8_t*>(&nonce) + NONCE_SIZE);

	MoneroBlockBroadcastHeader data;

	data.header_size = static_cast<uint32_t>(blob.size());

	blob.insert(blob.end(), version);

	writeVarint(unlock_height, blob);

	blob.push_back(1);
	blob.push_back(TXIN_GEN);

	writeVarint(unlock_height - MINER_REWARD_UNLOCK_TIME, blob);

	auto arr = outputs->value.GetArray();

	if (arr.Empty()) {
		LOGWARN(3, "construct_monero_block_blob: outputs array is empty");
		return empty_blob;
	}

	if (arr.Size() > 10000) {
		LOGWARN(3, "construct_monero_block_blob: outputs array is too big (" << arr.Size() << ')');
		return empty_blob;
	}

	writeVarint(arr.Size(), blob);

	const bool is_carrot = (major_version >= HARDFORK_VERSION_CARROT);

	for (auto* i = arr.begin(); i != arr.end(); ++i) {
		if (!i->IsObject()) {
			LOGWARN(3, "construct_monero_block_blob: outputs element is not an object");
			return empty_blob;
		}

		auto amount = i->FindMember("amount");
		if ((amount == i->MemberEnd()) || !amount->value.IsUint64()) {
			LOGWARN(3, "construct_monero_block_blob: amount not found or is not UInt64");
			return empty_blob;
		}

		auto target = i->FindMember(is_carrot ? "to_carrot_v1" : "to_tagged_key");
		if ((target == i->MemberEnd()) || !target->value.IsObject()) {
			LOGWARN(3, "construct_monero_block_blob: tx tag not found or is not an object");
			return empty_blob;
		}

		writeVarint(amount->value.GetUint64(), blob);
		blob.push_back(is_carrot ? TXOUT_TO_CARROT_V1 : TXOUT_TO_TAGGED_KEY);

		if (!writeHex(target->value, "key", HASH_SIZE, blob)) {
			return empty_blob;
		}

		if (is_carrot) {
			if (!writeHex(target->value, "view_tag", CARROT_VIEW_TAG_BYTES, blob) ||
				!writeHex(target->value, "encrypted_janus_anchor", CARROT_JANUS_ANCHOR_BYTES, blob)) {
				return empty_blob;
			}
		}
		else if (!writeHex(target->value, "view_tag", 1, blob)) {
			return empty_blob;
		}
	}

	std::vector<uint8_t> t;
	if (!from_hex(extra.c_str(), extra.length(), t) || (t.size() < HASH_SIZE + 1)) {
		LOGWARN(3, "construct_monero_block_blob: invalid extra " << extra);
		return empty_blob;
	}

	writeVarint(t.size(), blob);
	blob.insert(blob.end(), t.begin(), t.end());

	blob.push_back(0);

	data.miner_tx_size = static_cast<uint32_t>(blob.size()) - data.header_size;

	auto arr2 = tx_hashes->value.GetArray();

	writeVarint(arr2.Size(), blob);
	out_transaction_hashes.reserve(arr2.Size());

	for (auto* i = arr2.begin(); i != arr2.end(); ++i) {
		if (!i->IsString()) {
			LOGWARN(3, "construct_monero_block_blob: tx_hash is not a string");
			out_transaction_hashes.clear();
			return empty_blob;
		}
		if (!from_hex(i->GetString(), i->GetStringLength(), h)) {
			LOGWARN(3, "construct_monero_block_blob: invalid tx_hash " << i->GetString());
			out_transaction_hashes.clear();
			return empty_blob;
		}
		blob.insert(blob.end(), h.h, h.h + HASH_SIZE);
		out_transaction_hashes.emplace_back(h);
	}

	if (major_version >= HARDFORK_VERSION_FCMP_PP) {
		uint32_t n_tree_layers;

		if (!parseValue(*value, "fcmp_pp_n_tree_layers", n_tree_layers) || (n_tree_layers > FCMP_PLUS_PLUS_MAX_LAYERS)) {
			LOGWARN(3, "construct_monero_block_blob: fcmp_pp_n_tree_layers not found or invalid");
			out_transaction_hashes.clear();
			return empty_blob;
		}

		blob.push_back(static_cast<uint8_t>(n_tree_layers));

		if (!writeHex(*value, "fcmp_pp_tree_root", HASH_SIZE, blob)) {
			out_transaction_hashes.clear();
			return empty_blob;
		}
	}

	const uint8_t* p = reinterpret_cast<const uint8_t*>(&data);
	blob.insert(blob.begin(), p, p + sizeof(data));

	return blob;
}

void ZMQReader::parse(char* data, size_t size)
{
	const uint64_t cur_time_mcs = microseconds_since_epoch();

	char* value = data;
	const char* end = data + size;

	while ((value < end) && (*value != ':')) {
		++value;
	}

	if (value >= end) {
		LOGWARN(1, "ZeroMQ message doesn't have ':' delimiter, skipping it");
		return;
	}

	*value = '\0';
	++value;

	using namespace rapidjson;

	Document doc;
	if (doc.Parse(value, end - value).HasParseError()) {
		LOGWARN(1, "ZeroMQ message failed to parse, skipping it");
		return;
	}

	if (strcmp(data, "json-minimal-txpool_add") == 0) {
		if (!doc.IsArray()) {
			LOGWARN(1, "json-minimal-txpool_add is not an array, skipping it");
			return;
		}

		TxMempoolData tx;
		tx.time_received_mcs = cur_time_mcs;

		for (SizeType i = 0, n = doc.Size(); i < n; ++i) {
			const auto& v = doc[i];
			if (PARSE(v, tx, id) && PARSE(v, tx, blob_size) && PARSE(v, tx, weight) && PARSE(v, tx, fee)) {
				m_handler->handle_tx(tx);
			}
			else {
				LOGWARN(1, "transaction #" << (i + 1) << " in json-minimal-txpool_add failed to parse, skipped it");
			}
		}
	}
	else if (strcmp(data, "json-full-miner_data") == 0) {
		if (!doc.IsObject()) {
			LOGWARN(1, "json-full-miner_data is not an object, skipping it");
			return;
		}

		if (!PARSE(doc, m_minerData, major_version) ||
			!PARSE(doc, m_minerData, height) ||
			!PARSE(doc, m_minerData, prev_id) ||
			!PARSE(doc, m_minerData, seed_hash) ||
			!PARSE(doc, m_minerData, median_weight) ||
			!PARSE(doc, m_minerData, already_generated_coins) ||
			!PARSE(doc, m_minerData, difficulty)) {
			LOGWARN(1, "json-full-miner_data failed to parse, skipping it");
			return;
		}

		if (m_minerData.major_version >= HARDFORK_VERSION_FCMP_PP) {
			if (!PARSE(doc, m_minerData, fcmp_pp_n_tree_layers) ||
				!PARSE(doc, m_minerData, fcmp_pp_tree_root)) {
				LOGWARN(1, "json-full-miner_data failed to parse FCMP++ data, skipping it");
				return;
			}
		}

		m_minerData.tx_backlog.clear();

		// Can be missing if there is no backlog
		if (doc.HasMember("tx_backlog")) {
			const auto& tx_backlog = doc["tx_backlog"];

			if (!tx_backlog.IsArray()) {
				LOGWARN(1, "'tx_backlog' in json-full-miner_data is not an array, skipping it");
				return;
			}

			SizeType n = tx_backlog.Size();

			if (n > 65536) {
				LOGWARN(1, "'tx_backlog' is too big (" << n << "), cropping it to 65536");
				n = 65536;
			}

			m_minerData.tx_backlog.reserve(n);

			for (SizeType i = 0; i < n; ++i) {
				const auto& v = tx_backlog[i];

				TxMempoolData tx;
				tx.time_received_mcs = cur_time_mcs;

				if (PARSE(v, tx, id) && PARSE(v, tx, weight) && PARSE(v, tx, fee)) {
					m_minerData.tx_backlog.push_back(tx);
				}
				else {
					LOGWARN(1, "transaction #" << (i + 1) << " in json-full-miner_data `tx_backlog` failed to parse, skipped it");
				}
			}
		}

		m_minerData.time_received_mcs = cur_time_mcs;

		m_handler->handle_miner_data(m_minerData);
	}
	else if (strcmp(data, "json-full-chain_main") == 0) {
		if (!doc.IsArray()) {
			LOGWARN(1, "json-full-chain_main is not an array, skipping it");
			return;
		}

		auto arr = doc.GetArray();

		std::vector<std::vector<uint8_t>> blobs;

		if (arr.Size() > 1000) {
			LOGWARN(1, "json-full-chain_main too many blobs (" << arr.Size() << "), skipping it");
			return;
		}

		blobs.reserve(arr.Size());

		for (auto* i = arr.begin(); i != arr.end(); ++i) {
			std::vector<hash> tx_hashes;
			blobs.emplace_back(construct_monero_block_blob(i, tx_hashes));

			if (blobs.back().empty()) {
				blobs.pop_back();
				continue;
			}

			if (!PARSE(*i, m_chainmainData, timestamp)) {
				LOGWARN(1, "json-full-chain_main timestamp failed to parse, skipping it");
				continue;
			}

			auto it = i->FindMember("miner_tx");
			if ((it == i->MemberEnd()) || !it->value.IsObject()) {
				LOGWARN(1, "json-full-chain_main miner_tx not found, skipping it");
				continue;
			}

			auto extra_it = it->value.FindMember("extra");
			if ((extra_it == it->value.MemberEnd()) || !extra_it->value.IsString()) {
				LOGWARN(1, "json-full-chain_main extra not found, skipping it");
				continue;
			}

			auto inputs_it = it->value.FindMember("inputs");
			if ((inputs_it == it->value.MemberEnd()) || !inputs_it->value.IsArray()) {
				LOGWARN(1, "json-full-chain_main inputs not found, skipping it");
				continue;
			}

			// Get block reward from miner_tx outputs
			m_chainmainData.reward = 0;

			auto outputs_it = it->value.FindMember("outputs");
			if ((outputs_it != it->value.MemberEnd()) && outputs_it->value.IsArray()) {
				auto outputs = outputs_it->value.GetArray();
				for (SizeType j = 0, n = outputs.Size(); j < n; ++j) {
					if (outputs[j].IsObject()) {
						auto amount_it = outputs[j].FindMember("amount");
						if (amount_it != outputs[j].MemberEnd() && amount_it->value.IsUint64()) {
							m_chainmainData.reward += amount_it->value.GetUint64();
						}
					}
				}
			}
			else {
				LOGWARN(1, "json-full-chain_main outputs not found");
			}

			auto inputs = inputs_it->value.GetArray();
			if ((inputs.Size() == 0) || !inputs[0].IsObject()) {
				LOGWARN(1, "json-full-chain_main inputs is not an array, skipping it");
				continue;
			}

			it = inputs[0].FindMember("gen");
			if ((it == inputs[0].MemberEnd()) || !it->value.IsObject()) {
				LOGWARN(1, "json-full-chain_main gen not found, skipping it");
				continue;
			}

			if (!PARSE(it->value, m_chainmainData, height)) {
				LOGWARN(1, "json-full-chain_main height not found, skipping it");
				continue;
			}

			uint8_t major_version;

			if (!PARSE(*i, m_chainmainData, prev_id) || !parseValue(*i, "major_version", major_version) || (major_version < HARDFORK_VERSION_FCMP_PP) ||
				!PARSE(*i, m_chainmainData, fcmp_pp_n_tree_layers) || !PARSE(*i, m_chainmainData, fcmp_pp_tree_root)) {
				m_chainmainData.fcmp_pp_n_tree_layers = 0;
				m_chainmainData.fcmp_pp_tree_root = {};
			}

			m_handler->handle_chain_main(m_chainmainData, extra_it->value.GetString(), tx_hashes);
		}

		m_handler->handle_monero_block_broadcast(std::move(blobs));
	}
}

} // namespace p2pool
