#include <iostream>
#include <fstream>
#include <map>

using namespace std;

struct IpStats {
	int fails = 0;
	int successes = 0;
};

void analyzeFailedLogins(const string& filename) {
	const int BRUTE_FORCE_THRESHOLD = 5;
	ifstream file(filename);
	string ip, status, user;

	if (!file) {
		cout << "The file could not be open" << endl;
		return;
	}

	map<string, IpStats>failCounts;

	while (file >> ip >> status >> user) {
		while (file >> ip >> status >> user) {
			if (status == "FAIL") {
				failCounts[ip].fails++;
			}
			else if (status == "SUCCESS") {
				failCounts[ip].successes++;
			}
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

int main()
{
	analyzeFailedLogins("auth.log");
}