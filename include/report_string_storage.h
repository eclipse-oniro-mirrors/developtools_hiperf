/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef HIPERF_REPORT_STRING_STORAGE_H
#define HIPERF_REPORT_STRING_STORAGE_H

#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>

namespace OHOS {
namespace Developtools {
namespace HiPerf {
class ReportStringStorage {
public:
    const std::string& Hold(const std::string_view value)
    {
        if (value.empty()) {
            static const std::string empty;
            return empty;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        auto insertResult = values_.emplace(value);
        // References to unordered_set elements remain valid when the set is rehashed.
        return *insertResult.first;
    }

private:
    std::mutex mutex_;
    std::unordered_set<std::string> values_;
};
} // namespace HiPerf
} // namespace Developtools
} // namespace OHOS
#endif // HIPERF_REPORT_STRING_STORAGE_H
