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
#include "params.h"
#include "stratum_server.h"
#include "p2p_server.h"
#include "i2p.h"
#include <fstream>

#ifdef WITH_GRPC
#include "merge_mining_client.h"
#include "merge_mining_client_tari.h"
#endif

void p2pool_usage();

namespace p2pool {

static constexpr uint64_t MIN_STRATUM_BAN_TIME = UINT64_C(1);
static constexpr uint64_t MAX_STRATUM_BAN_TIME = (UINT64_C(1) << 34) - 1;

Params::Params(const std::vector<std::vector<std::string>>& args)
{
	for (const auto& arg : args) {
		// Ignore empty parameters
		if (arg.empty() || arg[0].empty()) {
			continue;
		}

		if (!process_arg(arg)) {
			fprintf(stderr, "Unknown or invalid command line parameter \"%s\"\n\n", arg[0].c_str());
			p2pool_usage();
			throw std::exception();
		}
	}

	if (!m_onionAddress.empty()) {
		m_onionPubkey = from_onion_v3(m_onionAddress);

		if (m_onionPubkey.empty()) {
			fprintf(stderr, "Failed to parse \"%s\"\n", m_onionAddress.c_str());
			throw std::exception();
		}
	}

	if (!m_i2pAddress.empty()) {
		m_i2pDestinationHash = from_i2p_b32(m_i2pAddress);

		if (m_i2pDestinationHash.empty()) {
			fprintf(stderr, "Failed to parse \"%s\"\n", m_i2pAddress.c_str());
			throw std::exception();
		}
	}

	auto invalid_host = [](const Host& h)
	{
		if (!h.valid()) {
			fprintf(stderr, "Invalid host %s:%d:ZMQ:%d. Try \"p2pool --help\".\n", h.m_address.c_str(), h.m_rpcPort, h.m_zmqPort);
			return true;
		}
		return false;
	};

	m_hosts.erase(std::remove_if(m_hosts.begin(), m_hosts.end(), invalid_host), m_hosts.end());

	if (m_hosts.empty()) {
		m_hosts.emplace_back();
	}

	const int p2p_port = m_mini ? DEFAULT_P2P_PORT_MINI : (m_nano ? DEFAULT_P2P_PORT_NANO : DEFAULT_P2P_PORT);

	if (m_noClearnetP2P) {
		char buf[48] = {};
		log::Stream s(buf);
		s << "127.0.0.1:" << p2p_port;

		m_p2pAddresses = buf;
	}
	else if (m_p2pAddresses.empty()) {
		char buf[48] = {};
		log::Stream s(buf);
		s << "[::]:" << p2p_port << ",0.0.0.0:" << p2p_port;

		m_p2pAddresses = buf;
	}

	if (m_stratumAddresses.empty()) {
		const int stratum_port = DEFAULT_STRATUM_PORT;

		char buf[48] = {};
		log::Stream s(buf);
		s << "[::]:" << stratum_port << ",0.0.0.0:" << stratum_port;

		m_stratumAddresses = buf;
	}

	if(m_stratumBanTime < MIN_STRATUM_BAN_TIME) {
		fprintf(stderr, "Value for --stratum-ban-time is too low, adjusting to %llu\n", static_cast<unsigned long long>(MIN_STRATUM_BAN_TIME));
		m_stratumBanTime = MIN_STRATUM_BAN_TIME;
	} else if(m_stratumBanTime > MAX_STRATUM_BAN_TIME) {
		fprintf(stderr, "Value for --stratum-ban-time is too high, adjusting to %llu\n", static_cast<unsigned long long>(MAX_STRATUM_BAN_TIME));
		m_stratumBanTime = MAX_STRATUM_BAN_TIME;
	}

	char display_wallet_buf[Wallet::ADDRESS_LENGTH] = {};

	if (m_mainWallet.valid() && m_subaddress.valid()) {
		if (!m_miningWallet.assign(m_subaddress.spend_public_key(), m_mainWallet.view_public_key(), m_mainWallet.get_type(), false)) {
			fprintf(stderr, "Failed to configure the mining wallet, falling back to %s\n", m_mainWallet.encode().c_str());
			m_miningWallet = m_mainWallet;
			m_mainWallet.encode(display_wallet_buf);
		}
		else {
			m_subaddress.encode(display_wallet_buf);
		}
	}
	else if (m_mainWallet.valid()) {
		m_miningWallet = m_mainWallet;
		m_mainWallet.encode(display_wallet_buf);
	}

	m_displayWallet.assign(display_wallet_buf, Wallet::ADDRESS_LENGTH);

	for (Params::Host& h : m_hosts) {
		if (!h.init_display_name(*this)) {
			throw std::exception();
		}
	}

	// If the data directory is not set, check if P2Pool has write access to the current directory
	// If it doesn't, switch to user's home directory
	if (m_dataDir.empty()) {
		std::ofstream f("p2pool.tmp");
		if (f && f.put(' ')) {
			f.close();
			std::remove("p2pool.tmp");
		}
		else {
			char buf[1024];
			size_t size = sizeof(buf);

			if (uv_os_homedir(buf, &size) == 0) {
				m_dataDir.assign(buf, size);
				fixup_path(m_dataDir);

				m_dataDir += ".p2pool/";

				if (m_mini) {
					m_dataDir += "mini/";
				}
				else if (m_nano) {
					m_dataDir += "nano/";
				}
			}
		}
	}
	else {
		fixup_path(m_dataDir);
	}

	// Detect the proxy type
	if (!m_socks5Proxy.empty() && (m_socks5ProxyType == ProxyType::AUTO)) {
		m_socks5ProxyType = ProxyType::INVALID;

		const size_t k = m_socks5Proxy.find_last_of(':');

		if ((k != std::string::npos) && (k < m_socks5Proxy.length() - 1)) {
			const unsigned long port = strtoul(m_socks5Proxy.substr(k + 1).c_str(), nullptr, 10);

			if ((port > 0) && (port < 65536)) {
				switch (port) {
				case 9050:
					m_socks5ProxyType = ProxyType::TOR;
					break;

				case 4447:
					m_socks5ProxyType = ProxyType::I2P;
					break;

				default:
					m_socks5ProxyType = ProxyType::PLAIN;
					break;
				}
			}
		}
	}
}

bool Params::process_arg(const std::vector<std::string>& arg)
{
	if ((arg[0] == "host") && has1(arg)) {
		const std::string& address = arg[1];

		if (m_hosts.empty()) {
			m_hosts.emplace_back();
			m_hosts.back().m_address = address;
		}
		else {
			const Host& h = m_hosts.back();

			int32_t rpc_port = h.m_rpcPort;
			int32_t zmq_port = h.m_zmqPort;

			// Better not to use "h" here because emplace_back can reallocate
			m_hosts.emplace_back(address, rpc_port, zmq_port, std::string());
		}

		return true;
	}

	if ((arg[0] == "rpc-port") && has1(arg)) {
		if (m_hosts.empty()) {
			m_hosts.emplace_back();
		}

		m_hosts.back().m_rpcPort = static_cast<int32_t>(std::min(std::max(strtoul(arg[1].c_str(), nullptr, 10), 1UL), 65535UL));
		return true;
	}

	if ((arg[0] == "zmq-port") && has1(arg)) {
		if (m_hosts.empty()) {
			m_hosts.emplace_back();
		}

		m_hosts.back().m_zmqPort = static_cast<int32_t>(std::min(std::max(strtoul(arg[1].c_str(), nullptr, 10), 1UL), 65535UL));
		return true;
	}

	if (arg[0] == "light-mode") {
		m_lightMode = true;
		return true;
	}

	if ((arg[0] == "wallet") && has1(arg)) {
		const char* s = arg[1].c_str();

		if (!m_mainWallet.decode(s)) {
			fprintf(stderr, "Wallet %s failed to decode\n", s);
		}

		return true;
	}

	if ((arg[0] == "subaddress") && has1(arg)) {
		const char* s = arg[1].c_str();

		if (!m_subaddress.decode(s)) {
			fprintf(stderr, "Subaddress %s failed to decode\n", s);
		}

		m_hasSubaddress = true;

		return true;
	}

	if ((arg[0] == "stratum") && has1(arg)) {
		m_stratumAddresses = arg[1];
		return true;
	}

	if ((arg[0] == "stratum-ban-time") && has1(arg)) {
		m_stratumBanTime = strtoull(arg[1].c_str(), nullptr, 10);
		return true;
	}

	if ((arg[0] == "p2p") && has1(arg)) {
		m_p2pAddresses = arg[1];
		return true;
	}

	if ((arg[0] == "addpeers") && has1(arg)) {
		m_p2pPeerList = arg[1];
		return true;
	}

	if ((arg[0] == "loglevel") && has1(arg)) {
		const int level = std::min(std::max<int>(static_cast<int>(strtol(arg[1].c_str(), nullptr, 10)), 0), log::MAX_GLOBAL_LOG_LEVEL);
		log::GLOBAL_LOG_LEVEL.store(level, std::memory_order_relaxed);
		return true;
	}

	if ((arg[0] == "data-dir") && has1(arg)) {
		m_dataDir = arg[1];
		return true;
	}

	if ((arg[0] == "log-file") && has1(arg)) {
		m_logFilePath = arg[1];
		return true;
	}

	if ((arg[0] == "no-console-log")) {
		m_consoleLogEnabled = false;
		return true;
	}

	if ((arg[0] == "no-log-file")) {
		m_logFileEnabled = false;
		return true;
	}

	if ((arg[0] == "disable-log")) {
		m_consoleLogEnabled = false;
		m_logFileEnabled = false;
		return true;
	}

	if ((arg[0] == "sidechain-config") && has1(arg)) {
		m_sidechainConfig = arg[1];
		return true;
	}

	if ((arg[0] == "data-api") && has1(arg)) {
		m_apiPath = arg[1];
		return true;
	}

	if ((arg[0] == "local-api") || (arg[0] == "stratum-api")) {
		m_localStats = true;
		return true;
	}

	if (arg[0] == "no-cache") {
		m_blockCache = false;
		return true;
	}

	if (arg[0] == "no-color") {
		log::CONSOLE_COLORS = false;
		return true;
	}

#ifdef WITH_RANDOMX
	if (arg[0] == "no-randomx") {
		m_disableRandomX = true;
		return true;
	}
#endif

	if (((arg[0] == "out-peers") || (arg[0] == "outpeers")) && has1(arg)) {
		m_maxOutgoingPeers = std::min(std::max(strtoul(arg[1].c_str(), nullptr, 10), 10UL), 450UL);
		return true;
	}

	if (((arg[0] == "in-peers") || (arg[0] == "inpeers")) && has1(arg)) {
		m_maxIncomingPeers = std::min(std::max(strtoul(arg[1].c_str(), nullptr, 10), 10UL), 450UL);
		return true;
	}

	if (((arg[0] == "in-peers-localhost") || (arg[0] == "inpeers-localhost")) && has1(arg)) {
		m_maxIncomingPeersLocalhost = std::min(std::max(strtoul(arg[1].c_str(), nullptr, 10), 10UL), 450UL);
		return true;
	}

	if ((arg[0] == "start-mining") && has1(arg)) {
		m_minerThreads = std::min(std::max(strtoul(arg[1].c_str(), nullptr, 10), 1UL), 64UL);
		return true;
	}

	if (arg[0] == "mini") {
		m_mini = true;
		return true;
	}

	if (arg[0] == "nano") {
		m_nano = true;
		return true;
	}

	if (arg[0] == "no-autodiff") {
		m_autoDiff = false;
		return true;
	}

	if ((arg[0] == "rpc-login") && has1(arg)) {
		if (m_hosts.empty()) {
			m_hosts.emplace_back();
		}

		m_hosts.back().m_rpcLogin = arg[1];
		return true;
	}

#ifdef WITH_TLS
	if (arg[0] == "rpc-ssl") {
		if (m_hosts.empty()) {
			m_hosts.emplace_back();
		}

		m_hosts.back().m_rpcSSL = true;
		return true;
	}

	if ((arg[0] == "rpc-ssl-fingerprint") && has1(arg)) {
		if (m_hosts.empty()) {
			m_hosts.emplace_back();
		}

		m_hosts.back().m_rpcSSL_Fingerprint = arg[1];
		return true;
	}
#endif

	if ((arg[0] == "socks5") && has1(arg)) {
		m_socks5Proxy = arg[1];
		return true;
	}

	if ((arg[0] == "socks5-proxy-type") && has1(arg)) {
		const std::string s = tolower(arg[1]);

		m_socks5ProxyType = ProxyType::INVALID;

		if (s == "auto")  m_socks5ProxyType = ProxyType::AUTO;
		if (s == "plain") m_socks5ProxyType = ProxyType::PLAIN;
		if (s == "tor")   m_socks5ProxyType = ProxyType::TOR;
		if (s == "i2p")   m_socks5ProxyType = ProxyType::I2P;

		return m_socks5ProxyType != ProxyType::INVALID;
	}

	if (arg[0] == "no-dns") {
		m_dns = false;
		disable_resolve_host = true;
		return true;
	}

	if ((arg[0] == "p2p-external-port") && has1(arg)) {
		m_p2pExternalPort = static_cast<int32_t>(std::min(std::max(strtoul(arg[1].c_str(), nullptr, 10), 1UL), 65535UL));
		return true;
	}

#ifdef WITH_UPNP
	if ((arg[0] == "no-upnp") || (arg[0] == "no-igd")) {
		m_upnp = false;
		return true;
	}

	if (arg[0] == "upnp-stratum") {
		m_upnpStratum = true;
		return true;
	}
#endif

	if ((arg[0] == "merge-mine") && has1(arg) && has2(arg)) {
		m_mergeMiningHosts.emplace_back(arg[1], arg[2], has3(arg) ? arg[3] : std::string());
		return true;
	}

#ifdef WITH_TLS
	if ((arg[0] == "tls-cert") && has1(arg)) {
		m_tlsCert = arg[1];
		return true;
	}

	if ((arg[0] == "tls-cert-key") && has1(arg)) {
		m_tlsCertKey = arg[1];
		return true;
	}
#endif

	if (arg[0] == "no-stratum-http") {
		m_enableStratumHTTP = false;
		return true;
	}

#ifdef WITH_MERGE_MINING_DONATION
	if ((arg[0] == "adkf") && has1(arg)) {
		m_authorKeyFile = arg[1];
		return true;
	}
#endif

	if (arg[0] == "full-validation") {
		m_enableFullValidation = true;
		return true;
	}

	if ((arg[0] == "onion-address") && has1(arg)) {
		m_onionAddress = arg[1];
		return true;
	}

	if ((arg[0] == "i2p-address") && has1(arg)) {
		m_i2pAddress = arg[1];
		return true;
	}

	if (arg[0] == "no-clearnet-p2p") {
		m_noClearnetP2P = true;
		return true;
	}

	if (arg[0] == "stratum-proxy-protocol") {
		m_stratumProxyProtocol = true;
		return true;
	}

	if (arg[0] == "p2p-proxy-protocol") {
		m_p2pProxyProtocol = true;
		return true;
	}

	return false;
}

bool Params::valid() const
{
	if (!m_mainWallet.valid() || !m_miningWallet.valid()) {
		fprintf(stderr, "Invalid wallet address. Try \"p2pool --help\".\n");
		return false;
	}

	if (m_mainWallet.is_subaddress()) {
		fprintf(stderr, "Wallet address must be a main address (starting with 4...). Try \"p2pool --help\".\n");
		return false;
	}

	if (m_subaddress.valid()) {
		if (!m_subaddress.is_subaddress()) {
			fprintf(stderr, "Subaddress must start with 8... Try \"p2pool --help\".\n");
			return false;
		}
		if (m_subaddress.get_type() != m_mainWallet.get_type()) {
			fprintf(stderr, "Subaddress must belong to the same network type as the main wallet address. Try \"p2pool --help\".\n");
			return false;
		}
	}

	if (!m_mainWallet.torsion_check()) {
		fprintf(stderr, "%s didn't pass the torsion check. It will be incompatible with FCMP++.\n", m_mainWallet.encode().c_str());
		return false;
	}

	if (m_hasSubaddress && !m_subaddress.valid()) {
		if (!m_subaddress.torsion_check()) {
			fprintf(stderr, "%s didn't pass the torsion check. It will be incompatible with FCMP++.\n", m_subaddress.encode().c_str());
		}
		else {
			fprintf(stderr, "%s is invalid\n", m_subaddress.encode().c_str());
		}
		return false;
	}

	if (m_mergeMiningHosts.size() > 10) {
		fprintf(stderr, "Too many merge mining blockchains.\n");
		return false;
	}

#ifdef WITH_TLS
	if (m_tlsCert.empty() != m_tlsCertKey.empty()) {
		fprintf(stderr, "Both --tls-cert and --tls-cert-key files must be specified\n");
		return false;
	}
#endif

	if (m_mini && m_nano) {
		fprintf(stderr, "You can't have both --mini and --nano in the command line\n");
		return false;
	}

	if (m_socks5ProxyType == ProxyType::INVALID) {
		fprintf(stderr, "Invalid SOCKS5 proxy type. Check the --socks5 and --socks5-proxy-type parameters.\n");
		return false;
	}

	return true;
}

#ifdef WITH_GRPC
bool Params::grpc_needed() const
{
	for (const MergeMiningHost& h : m_mergeMiningHosts) {
		if (h.m_host.find(MergeMiningClientTari::TARI_PREFIX) == 0) {
			return true;
		}
	}

	return false;
}
#endif


bool Params::Host::init_display_name(const Params& p)
{
	m_displayName = m_address;

	if (p.m_socks5Proxy.empty()) {
		if (p.m_dns) {
			bool is_v6;
			if (!resolve_host(m_address, is_v6)) {
				fprintf(stderr, "resolve_host failed for %s\n", m_address.c_str());
				return false;
			}
		}
		else if (m_address.find_first_not_of("0123456789.:") != std::string::npos) {
			fprintf(stderr, "Can't resolve hostname %s with DNS disabled\n", m_address.c_str());
			return false;
		}
	}

	char buf[log::Stream::BUF_SIZE + 1];
	buf[0] = '\0';
	log::Stream s(buf);

	s << m_displayName << (m_rpcSSL ? ":RPC-SSL " : ":RPC ") << m_rpcPort << ":ZMQ " << m_zmqPort;
	if (m_address != m_displayName) {
		s << " (" << m_address << ')';
	}

	m_displayName.assign(buf, s.m_pos);

	return true;
}

} // namespace p2pool
