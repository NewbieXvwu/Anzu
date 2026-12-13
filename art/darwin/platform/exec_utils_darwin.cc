// SPDX-License-Identifier: Apache-2.0
// Darwin's ExecUtils: the runtime never starts a subprocess here (no dex2oat,
// odrefresh or profman), so every request fails as "failed to start".
#include "exec_utils.h"

#include <cerrno>

namespace art {
namespace {
std::string Refusal(const std::vector<std::string>& arg_vector) {
  return "subprocesses are not available on Darwin: " +
         (arg_vector.empty() ? std::string("<empty command>") : arg_vector.front());
}
}  // namespace

bool ExecUtils::Exec(const std::vector<std::string>& arg_vector, std::string* error_msg) const {
  return ExecAndReturnCode(arg_vector, error_msg) == 0;
}

int ExecUtils::ExecAndReturnCode(const std::vector<std::string>& arg_vector,
                                 std::string* error_msg) const {
  ExecResult result = ExecAndReturnResult(arg_vector, /*timeout_sec=*/-1, error_msg);
  return result.status == ExecResult::kExited ? result.exit_code : -1;
}

ExecResult ExecUtils::ExecAndReturnResult(const std::vector<std::string>& arg_vector,
                                          int timeout_sec,
                                          std::string* error_msg) const {
  return ExecAndReturnResult(arg_vector, timeout_sec, ExecCallbacks(),
                             /*new_process_group=*/false, /*stat=*/nullptr, error_msg);
}

ExecResult ExecUtils::ExecAndReturnResult(const std::vector<std::string>& arg_vector,
                                          [[maybe_unused]] int timeout_sec,
                                          [[maybe_unused]] const ExecCallbacks& callbacks,
                                          [[maybe_unused]] bool new_process_group,
                                          [[maybe_unused]] ProcessStat* stat,
                                          std::string* error_msg) const {
  *error_msg = Refusal(arg_vector);
  errno = ENOTSUP;
  return ExecResult{.status = ExecResult::kStartFailed};
}

android::base::unique_fd ExecUtils::PidfdOpen([[maybe_unused]] pid_t pid) const {
  errno = ENOSYS;
  return android::base::unique_fd(-1);
}

std::string ExecUtils::GetProcStat([[maybe_unused]] pid_t pid) const { return ""; }

std::optional<int64_t> ExecUtils::GetUptimeMs(std::string* error_msg) const {
  timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
    *error_msg = "clock_gettime failed";
    return std::nullopt;
  }
  return int64_t{now.tv_sec} * 1000 + now.tv_nsec / 1000000;
}

int64_t ExecUtils::GetTicksPerSec() const { return sysconf(_SC_CLK_TCK); }

}  // namespace art
