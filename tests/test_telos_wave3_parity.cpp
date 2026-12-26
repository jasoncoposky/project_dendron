#include "dendron/active_lite3.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/pass.hpp"
#include "dendron/types.hpp"
#include "test_main.hpp"

#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <bit>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>

using namespace dendron;

#ifdef DENDRON_USE_TELOS
namespace {
telos_slice_u8 as_s(std::string_view sv) noexcept {
    return telos_slice_u8{reinterpret_cast<const uint8_t*>(sv.data()),
                          static_cast<int64_t>(sv.size())};
}
}  // namespace

TEST(wave3_pass_kernels_fold_and_dedup) {
    uint32_t ot = 0;
    uint64_t ow = 0;
    // Not(true) -> false
    ASSERT_EQ(dendron_fold_unary_pod(0, 1, 1, {&ot, 1}, {&ow, 1}), 1);
    ASSERT_EQ(ot, 1u);
    ASSERT_EQ(ow, 0u);
    // Neg(INT64_MIN) -> rejected (0)
    const uint64_t min_bits = static_cast<uint64_t>(std::numeric_limits<int64_t>::min());
    ASSERT_EQ(dendron_fold_unary_pod(1, 2, min_bits, {&ot, 1}, {&ow, 1}), 0);
    // Add(i64 3, f64 2.5) -> f64 5.5
    const uint64_t f25 = std::bit_cast<uint64_t>(2.5);
    ASSERT_EQ(dendron_fold_binary_pod(0, 2, 3, 3, f25, {&ot, 1}, {&ow, 1}), 1);
    ASSERT_EQ(ot, 3u);
    ASSERT_EQ(std::bit_cast<double>(ow), 5.5);
    // Div by 0.0 -> rejected
    const uint64_t f0 = std::bit_cast<uint64_t>(0.0);
    ASSERT_EQ(dendron_fold_binary_pod(3, 3, f25, 3, f0, {&ot, 1}, {&ow, 1}), 0);

    // Dedup sorted i64
    int64_t arr[7] = {1, 1, 2, 3, 3, 3, 9};
    const int64_t new_n = dendron_dedup_sorted_i64({arr, 7});
    ASSERT_EQ(new_n, 4);
    ASSERT_EQ(arr[0], 1);
    ASSERT_EQ(arr[1], 2);
    ASSERT_EQ(arr[2], 3);
    ASSERT_EQ(arr[3], 9);
}

TEST(wave3_bc_emit_pack_and_patch) {
    const uint64_t packed = dendron_bc_pack_instr(
        static_cast<uint32_t>(ByteOp::JmpIfFalse), 2, 17, 99);
    Instruction ins{};
    std::memcpy(&ins, &packed, sizeof(ins));
    ASSERT_EQ(static_cast<uint8_t>(ins.op), static_cast<uint8_t>(ByteOp::JmpIfFalse));
    ASSERT_EQ(ins.flags, 2u);
    ASSERT_EQ(ins.a, 17u);
    ASSERT_EQ(ins.b, 99u);

    Instruction code[3] = {
        {ByteOp::Jmp, 0, 0, 0},
        {ByteOp::Pop, 0, 0, 0},
        {ByteOp::Halt, 0, 0, 0},
    };
    telos_mut_slice_u8 cb{reinterpret_cast<uint8_t*>(code), sizeof(code)};
    ASSERT_EQ(dendron_bc_patch_jump(cb, 0, 2), 1);
    ASSERT_EQ(code[0].b, 2u);
    ASSERT_EQ(dendron_bc_patch_jump(cb, 3, 2), 0);  // jump_pc OOB
    ASSERT_EQ(dendron_bc_patch_jump(cb, 0, 4), 0);  // target_pc OOB
}

TEST(wave3_lens_path_and_mask) {
    uint32_t ofs[8]{}, len[8]{}, hsh[8]{};
    const std::string_view p = "meta.patient.ssn";
    const int32_t cnt = dendron_lens_split_path(as_s(p), {ofs, 8}, {len, 8}, {hsh, 8}, 8);
    ASSERT_EQ(cnt, 3);
    ASSERT_EQ(p.substr(ofs[0], len[0]), "meta");
    ASSERT_EQ(p.substr(ofs[1], len[1]), "patient");
    ASSERT_EQ(p.substr(ofs[2], len[2]), "ssn");
    ASSERT_EQ(hsh[0], djb2_hash("meta"));
    ASSERT_EQ(hsh[1], djb2_hash("patient"));
    ASSERT_EQ(hsh[2], djb2_hash("ssn"));

    // Reject malformed dotted paths
    ASSERT_EQ(dendron_lens_split_path(as_s(""), {ofs, 8}, {len, 8}, {hsh, 8}, 8), -1);
    ASSERT_EQ(dendron_lens_split_path(as_s(".a"), {ofs, 8}, {len, 8}, {hsh, 8}, 8), -1);
    ASSERT_EQ(dendron_lens_split_path(as_s("a."), {ofs, 8}, {len, 8}, {hsh, 8}, 8), -1);
    ASSERT_EQ(dendron_lens_split_path(as_s("a..b"), {ofs, 8}, {len, 8}, {hsh, 8}, 8), -1);

    // Mask string
    std::string out(11, '\0');
    const int64_t written = dendron_lens_mask_string(
        as_s("123-45-6789"), 0, 4, static_cast<uint32_t>('*'),
        {reinterpret_cast<uint8_t*>(out.data()), 11});
    ASSERT_EQ(written, 11);
    ASSERT_EQ(out, "*******6789");
}

TEST(wave3_active_shape_and_version_tags) {
    ASSERT_EQ(dendron_active_type_compatible(kTypeFloat64, static_cast<uint32_t>(lite3cpp::Type::Int64)), 1);
    ASSERT_EQ(dendron_active_type_compatible(kTypeInt64, static_cast<uint32_t>(lite3cpp::Type::Float64)), 0);
    ASSERT_EQ(dendron_active_type_compatible(kTypeMap, static_cast<uint32_t>(lite3cpp::Type::Object)), 1);
    ASSERT_EQ(dendron_active_type_compatible(kTypeList, static_cast<uint32_t>(lite3cpp::Type::Array)), 1);

    ASSERT_EQ(dendron_active_check_i64_range(10, 1, 0, 1, 100), 0);
    ASSERT_EQ(dendron_active_check_i64_range(-1, 1, 0, 1, 100), 1);
    ASSERT_EQ(dendron_active_check_i64_range(101, 1, 0, 1, 100), 2);

    ASSERT_EQ(dendron_active_check_f64_range(std::numeric_limits<double>::quiet_NaN(), 1, 0.0, 1, 1.0), 3);
    ASSERT_EQ(dendron_active_check_f64_range(0.5, 1, 0.0, 1, 1.0), 0);

    ASSERT_EQ(dendron_active_check_version_tag(as_s("clinical.Study"), as_s("clinical.Study"), as_s("1"), as_s("1")), 1);
    ASSERT_EQ(dendron_active_check_version_tag(as_s("clinical.Study"), as_s("clinical.Study"), as_s("2"), as_s("1")), 0);
}
#else
TEST(wave3_fallback_smoke) {
    ASSERT_EQ(djb2_hash("meta"), djb2_hash("meta"));
}
#endif
