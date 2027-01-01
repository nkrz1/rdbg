#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
#include <cstddef>
#include <cstdint>
#else
#include <stdbool.h>
#endif

#if defined(_WIN32)
#  if defined(X64EMU_BUILD_DLL)
#    define X64EMU_API __declspec(dllexport)
#  elif defined(X64EMU_USE_DLL)
#    define X64EMU_API __declspec(dllimport)
#  else
#    define X64EMU_API
#  endif
#else
#  define X64EMU_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct x64emu_run_result
{
	int ok;
	uint64_t rip;
	uint64_t rax;
} x64emu_run_result;

X64EMU_API const char* x64emu_version(void);

X64EMU_API x64emu_run_result x64emu_run_code(const uint8_t* code, size_t size,
	uint64_t entry_offset,
	size_t max_instructions,
	int trace,
	uint64_t fs_base,
	uint64_t gs_base,
	uint64_t stack_base);

X64EMU_API x64emu_run_result x64emu_run_file(const char* path,
	uint64_t entry_offset,
	size_t max_instructions,
	int trace,
	uint64_t fs_base,
	uint64_t gs_base,
	uint64_t stack_base);

typedef bool (*x64emu_read_fn)(void* user, uint64_t address, void* buffer, size_t length);
typedef bool (*x64emu_write_fn)(void* user, uint64_t address, const void* buffer, size_t length);
typedef void (*x64emu_step_fn)(void* user, uint64_t rip, const uint8_t* bytes, uint8_t length, uint32_t type);

typedef struct x64emu_cpu_state
{
	uint64_t gpr[16];   /* 0=rax 1=rcx 2=rdx 3=rbx 4=rsp 5=rbp 6=rsi 7=rdi 8..15=r8..r15 */
	uint64_t rip;
	uint64_t rflags;
	uint64_t fs_base;
	uint64_t gs_base;
} x64emu_cpu_state;

typedef enum x64emu_stop_reason
{
	X64EMU_STOP_ADDRESS = 0,       /* rip == stop_address (the instruction is not executed) */
	X64EMU_STOP_BUDGET = 1,        /* max_instructions reached */
	X64EMU_STOP_FAULT = 2,         /* unsupported instruction, fetch or decode failed */
	X64EMU_STOP_MEMORY = 3,        /* memory read or write refused by a callback */
	X64EMU_STOP_NULL_RIP = 4       /* rip == 0 */
} x64emu_stop_reason;

typedef struct x64emu_run_result2
{
	int ok;                        /* 1 if STOP_ADDRESS */
	int reason;                    /* x64emu_stop_reason */
	uint64_t executed;             /* number of executed instructions */
	x64emu_cpu_state cpu;          /* final state */
	uint64_t fault_address;        /* valid if reason == MEMORY */
	int fault_is_write;            /* valid if reason == MEMORY */
} x64emu_run_result2;

X64EMU_API x64emu_run_result2 x64emu_run_memory(
	x64emu_read_fn read_fn, x64emu_write_fn write_fn, x64emu_step_fn step_fn,
	void* user,
	const x64emu_cpu_state* initial,
	uint64_t stop_address,
	size_t max_instructions);

#ifdef __cplusplus
}

namespace x64emu
{
	struct run_result
	{
		bool ok = false;
		std::uint64_t rip = 0;
		std::uint64_t rax = 0;
	};

	X64EMU_API auto version ( ) -> const char*;

	X64EMU_API auto run_code ( const std::uint8_t* code, std::size_t size,
					std::uint64_t entry_offset = 0,
					std::size_t max_instructions = 100000,
					bool trace = false,
					std::uint64_t fs_base = 0,
					std::uint64_t gs_base = 0,
					std::uint64_t stack_base = 0x7FFF00000000ULL ) -> run_result;

	X64EMU_API auto run_file ( const char* path,
					std::uint64_t entry_offset = 0,
					std::size_t max_instructions = 100000,
					bool trace = false,
					std::uint64_t fs_base = 0,
					std::uint64_t gs_base = 0,
					std::uint64_t stack_base = 0x7FFF00000000ULL ) -> run_result;

	X64EMU_API auto run_memory ( x64emu_read_fn read_fn, x64emu_write_fn write_fn, x64emu_step_fn step_fn,
					void* user,
					const x64emu_cpu_state* initial,
					std::uint64_t stop_address,
					std::size_t max_instructions ) -> x64emu_run_result2;
}
#endif
