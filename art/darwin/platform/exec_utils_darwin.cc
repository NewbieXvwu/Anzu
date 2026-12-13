// SPDX-License-Identifier: Apache-2.0
#include "exec_utils.h"
#include <cerrno>
namespace art {
int ExecAndReturnCode(std::vector<std::string>& args, std::string* error) {
  *error = "ART Apple interpreter-only experiment forbids subprocess execution: " +
      (args.empty() ? std::string("<empty command>") : args.front());
  errno = ENOTSUP;
  return -1;
}
bool Exec(std::vector<std::string>& args, std::string* error) {
  return ExecAndReturnCode(args, error) == 0;
}
int ExecAndReturnCode(std::vector<std::string>& args, time_t,
                      bool* timed_out, std::string* error) {
  *timed_out = false;  // Rejection, not an expired deadline or successful child.
  return ExecAndReturnCode(args, error);
}
}  // namespace art
