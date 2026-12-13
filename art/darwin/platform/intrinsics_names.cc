// SPDX-License-Identifier: Apache-2.0
// Names for Intrinsics in runtime CHECK messages. Upstream defines this
// operator in the optimizing compiler, which a Darwin build does not include.
#include <ostream>

#include "intrinsics_enum.h"

namespace art {

std::ostream& operator<<(std::ostream& os, const Intrinsics& intrinsic) {
  switch (intrinsic) {
    case Intrinsics::kNone:
      return os << "None";
#define ART_INTRINSIC_NAME(Name, ...) \
  case Intrinsics::k##Name:           \
    return os << #Name;
      ART_INTRINSICS_LIST(ART_INTRINSIC_NAME)
#undef ART_INTRINSIC_NAME
  }
  return os << "Intrinsics(" << static_cast<int>(intrinsic) << ")";
}

}  // namespace art
