// SPDX-License-Identifier: Apache-2.0
#include <string>
#include "odr_statslog/odr_statslog.h"
namespace art::odrefresh {
bool UploadStatsIfAvailable(std::string* error) {
  *error = "Android odrefresh/statsd reporting is not supported on Apple";
  return false;
}
}
