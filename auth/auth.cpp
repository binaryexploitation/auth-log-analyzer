#include <iostream>
#include <fstream>
#include <map>
#include <set>
#include <vector>

using namespace std;

const int BRUTE_FORCE_THRESHOLD = 5;
const int DISTINCT_IP_THRESHOLD = 3;
const int SPRAY_THRESHOLD = 5;

struct IpStats {
	int fails = 0;
	int successes = 0;
};

struct LogEntry {
	string ip;
	string status;
	string user;
};

vector<LogEntry> readLog(const string& filename) {
	ifstream file(filename);
	string ip, status, user;

	if (!file) {
		cout << "The file could not be open" << endl;
		return {};
	}

	vector<LogEntry> entries;
	while (file >> ip >> status >> user) {
		LogEntry e = { ip, status, user };
		entries.push_back(e);
	}

	return entries;
}

void analyzeFailedLogins(const vector<LogEntry>& entries) {
	map<string, set<string>> ipUsers;
	map<string, int> ipFails;

	map<string, IpStats>failCounts;

	for (const auto& e : entries) {
		if (e.status == "FAIL") {
			failCounts[e.ip].fails++;
		}
		else if (e.status == "SUCCESS") {
			failCounts[e.ip].successes++;
		}
	}
	
	for (auto pair : failCounts) {
		if (pair.second.fails >= BRUTE_FORCE_THRESHOLD && pair.second.successes > 0)
			cout << "[POSSIBLE COMPROMISE] " << pair.first << " -> "
			<< pair.second.fails << " failed, " << pair.second.successes << " success" << endl;
		else if (pair.second.fails >= BRUTE_FORCE_THRESHOLD)
			cout << "[BRUTEFORCE ALERT] " << pair.first << " -> "
			<< pair.second.fails << " failed tries" << endl;
		else
			cout << pair.first << " -> " << pair.second.fails << endl;
	}
}

void detectDistributedAttacks(const vector<LogEntry>& entries) {
	const int DISTINCT_IP_THRESHOLD = 3;
	map<string, set<string>> userIps;

	for (const auto& e : entries) {
		if (e.status == "FAIL") {
			userIps[e.user].insert(e.ip);
		}
	}

	for (auto pair : userIps) {
		if (pair.second.size() >= DISTINCT_IP_THRESHOLD) {
			cout << "[DISTRIBUTED ATTACK] " << pair.first << " attacked from " << pair.second.size() << " different IPs" << endl;
		}
	}
}

void detectPasswordSpraying(const vector<LogEntry>& entries) {
	map<string, set<string>> ipUsers;
	map<string, int> ipFails;

	for (const auto& e : entries) {
		if (e.status == "FAIL") {
			ipUsers[e.ip].insert(e.user);
			ipFails[e.ip]++;
		}
	}

	for (auto pair : ipUsers) {
		int distinct = pair.second.size();
		int total = ipFails[pair.first];

		if (distinct >= 5 && distinct == total) {
			cout << "[PASSWORD SPRAYING]" << pair.first << " tried " << distinct << " different accounts, once each" << endl;
		}
	}
}

int main() {
	vector<LogEntry> entries = readLog("auth.log");
	if (entries.empty()) return 1;

	analyzeFailedLogins(entries);
	detectDistributedAttacks(entries);
	detectPasswordSpraying(entries);
}