/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "perf_event_record.h"
#include "runtime_context.h"
#include "smo_processor.h"
#include "symbol_manager.h"
#include "symbols_file.h"

using namespace testing::ext;
using namespace OHOS::Developtools::HiPerf;

namespace {
void PutU32(std::vector<uint8_t>& data, size_t offset, uint32_t value)
{
    std::memcpy(data.data() + offset, &value, sizeof(value));
}

// well formed layout: smoHeader(8) + one merged so header(20) + one adlt map(16) +
// strtab "somename\0"(9) + soName(offset 53)
std::vector<uint8_t> MakeWellFormedPayload(const std::string& soName)
{
    std::vector<uint8_t> payload(64, 0);
    PutU32(payload, 4, 1);       // soNumber = 1
    PutU32(payload, 8 + 0, 28);  // mapOffset = 28
    PutU32(payload, 8 + 4, 16);  // mapSize = 16, one entry
    PutU32(payload, 8 + 8, 44);  // strtabOffset = 44
    PutU32(payload, 8 + 12, 9);  // strtabSize = 9
    PutU32(payload, 8 + 16, 53); // soOffset = 53
    PutU32(payload, 28 + 12, 0); // nameOffset = 0
    std::memcpy(payload.data() + 44, "somename", 9);
    std::memcpy(payload.data() + 53, soName.c_str(), soName.size() + 1);
    return payload;
}

// merged so header only: smoHeader(8) + one merged so header(20)
std::vector<uint8_t> MakeHeaderOnlyPayload(uint32_t mapOffset, uint32_t mapSize,
                                           uint32_t strtabOffset, uint32_t strtabSize, uint32_t soOffset)
{
    std::vector<uint8_t> payload(28, 0);
    PutU32(payload, 4, 1);           // soNumber = 1
    PutU32(payload, 8 + 0, mapOffset);
    PutU32(payload, 8 + 4, mapSize);
    PutU32(payload, 8 + 8, strtabOffset);
    PutU32(payload, 8 + 12, strtabSize);
    PutU32(payload, 8 + 16, soOffset);
    return payload;
}
} // namespace

class SmoProcessorTest : public testing::Test {
protected:
    void SetUp() override
    {
        processor_ = std::make_unique<SmoProcessor>(files_, manager_, noRegister_);
    }
    void TearDown() override
    {
        processor_->Clear();
    }
    static int32_t NoRegister(std::unique_ptr<SymbolsFile> file)
    {
        return 0;
    }
    std::vector<std::unique_ptr<SymbolsFile>> files_;
    RuntimeContext ctx_;
    std::vector<OHOS::HiviewDFX::DfxMap> kernelMaps_;
    SymbolManager manager_ {files_, kernelMaps_, ctx_};
    std::unique_ptr<SmoProcessor> processor_ {nullptr};
    static const SmoProcessor::SymbolsFileRegisterFunc noRegister_;
};

const SmoProcessor::SymbolsFileRegisterFunc SmoProcessorTest::noRegister_ =
    SmoProcessorTest::NoRegister;

HWTEST_F(SmoProcessorTest, UpdateFromRecordWellFormed, TestSize.Level1)
{
    PerfRecordSmoDetachingEvent record(MakeWellFormedPayload("libok.so"), 1, 0);
    processor_->UpdateFromRecord(record);
    const auto& soMapping = processor_->GetSoMappingMap();
    ASSERT_EQ(soMapping.size(), 1u);
    auto it = soMapping.find("libok.so");
    ASSERT_NE(it, soMapping.end());
    ASSERT_EQ(it->second.size(), 1u);
    EXPECT_EQ(it->second[0].originalSoName, "somename");
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordTruncatedHeader, TestSize.Level2)
{
    std::vector<uint8_t> payload = {0xab};
    PerfRecordSmoDetachingEvent record(payload, 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_EQ(processor_->GetSoMappingMap().size(), 0u);
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordSoOffsetOutOfBounds, TestSize.Level2)
{
    // soOffset 29 passes the declared bound (1 * 10000) but exceeds the 28 byte payload
    PerfRecordSmoDetachingEvent record(MakeHeaderOnlyPayload(8, 0, 0, 0, 29), 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_EQ(processor_->GetSoMappingMap().size(), 0u);
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordMapSizeOutOfBounds, TestSize.Level2)
{
    // mapSize 0x10000 walks the adlt map array far past the payload
    PerfRecordSmoDetachingEvent record(MakeHeaderOnlyPayload(8, 0x10000, 0, 0, 0), 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_EQ(processor_->GetSoMappingMap().size(), 0u);
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordNewStreamReplacesFragments, TestSize.Level2)
{
    PerfRecordSmoDetachingEvent first(MakeWellFormedPayload("libA.so"), 1, 0);
    processor_->UpdateFromRecord(first);
    EXPECT_EQ(processor_->GetSoMappingMap().count("libA.so"), 1u);

    // same size second stream: before the fix its fragments were dropped silently
    PerfRecordSmoDetachingEvent second(MakeWellFormedPayload("libB.so"), 1, 0);
    processor_->UpdateFromRecord(second);
    EXPECT_EQ(processor_->GetSoMappingMap().count("libA.so"), 1u);
    EXPECT_EQ(processor_->GetSoMappingMap().count("libB.so"), 1u);
}

HWTEST_F(SmoProcessorTest, PutSmoDataToRecordExactMultiple, TestSize.Level2)
{
    std::vector<size_t> fragmentSizes;
    auto callback = [&fragmentSizes](PerfEventRecord& record) -> bool {
        auto& smo = static_cast<PerfRecordSmoDetachingEvent&>(record);
        fragmentSizes.push_back(smo.binaryData.size());
        return true;
    };
    processor_->SetRecordMode(callback);
    PerfRecordSmoDataFragment fragment;
    processor_->PutSmoDataToRecord(fragment, 20000);
    ASSERT_EQ(fragmentSizes.size(), 2u);
    EXPECT_EQ(fragmentSizes[0], 10000u);
    EXPECT_EQ(fragmentSizes[1], 10000u);
}
