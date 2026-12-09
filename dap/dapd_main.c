// Headless debugger host. Reads line commands on stdin, drives the debug
// engine (demon + dbg_engine) without any window, and reports events as one
// JSON object per line on stdout.

////////////////////////////////
//~ Build Options

#define BUILD_CONSOLE_INTERFACE 1
#define BUILD_TITLE "raddbg-dap"

#define DMN_INIT_MANUAL 1
#define D_INIT_MANUAL 1

#define ARENA_TABLE_DEBUG BUILD_DEBUG
#pragma comment(lib, "winmm")

////////////////////////////////
//~ Includes

//- headers
#include "base/base_inc.h"
#include "x64/x64_inc.h"
#include "win32/win32_inc.h"
#include "linux/linux_inc.h"
#include "linker/base_ext/base_bit_array.h"
#include "artifact_cache/artifact_cache.h"
#include "rdi/rdi_local.h"
#include "rdi_make/rdi_make_local.h"
#include "minidump/minidump.h"
#include "minidump/minidump_parse.h"
#include "mdesk/mdesk.h"
#include "shell/shell_inc.h"
#include "socket/socket_inc.h"
#include "http/http_inc.h"
#include "symbol_server/symbol_server_inc.h"
#include "config/config_inc.h"
#include "content/content.h"
#include "file_stream/file_stream.h"
#include "text/text.h"
#include "mutable_text/mutable_text.h"
#include "coff/coff.h"
#include "coff/coff_parse.h"
#include "pe/pe.h"
#include "elf/elf.h"
#include "gnu/gnu.h"
#include "gnu/gnu_parse.h"
#include "elf/elf_parse.h"
#include "elf/elf_dump.h"
#include "codeview/codeview.h"
#include "codeview/codeview_parse.h"
#include "msf/msf.h"
#include "msf/msf_parse.h"
#include "pdb/pdb.h"
#include "pdb/pdb_parse.h"
#include "pdb/pdb_stringize.h"
#include "dwarf/dwarf_inc.h"
#include "eh_frame/eh_frame.h"
#include "eh_frame/eh_frame_dump.h"
#include "unwind/unwind_inc.h"
#include "rdi_from_coff/rdi_from_coff.h"
#include "rdi_from_elf/rdi_from_elf.h"
#include "rdi_from_codeview/rdi_from_codeview.h"
#include "rdi_from_pdb/rdi_from_pdb.h"
#include "rdi_from_dwarf/rdi_from_dwarf.h"
#include "radbin/radbin.h"
#include "arch/arch_inc.h"
#include "dbg_info/dbg_info.h"
#include "disasm/disasm_inc.h"
#include "stap/stap_parse.h"
#include "demon/demon_inc.h"
#include "dbg_server/dbg_server.h"
#include "eval/eval_inc.h"
#include "eval2/eval2.h"
#include "dbg_engine/dbg_engine_inc.h"
#include "eval_visualization/eval_visualization_inc.h"

//- stubs for GUI-layer hooks the engine expects
internal D_Entity *rd_ctrl_entity_from_eval_space(E_Space space);
internal String8List rd_possible_overrides_from_file_path(Arena *arena, String8 file_path);

//- impls
#include "base/base_inc.c"
#include "x64/x64.c"
#include "win32/win32_inc.c"
#include "linux/linux_inc.c"
#include "linker/base_ext/base_bit_array.c"
#include "artifact_cache/artifact_cache.c"
#include "rdi/rdi_local.c"
#include "rdi_make/rdi_make_local.c"
#include "minidump/minidump.c"
#include "minidump/minidump_parse.c"
#include "mdesk/mdesk.c"
#include "shell/shell_inc.c"
#include "socket/socket_inc.c"
#include "http/http_inc.c"
#include "symbol_server/symbol_server_inc.c"
#include "config/config_inc.c"
#include "content/content.c"
#include "file_stream/file_stream.c"
#include "text/text.c"
#include "mutable_text/mutable_text.c"
#include "coff/coff.c"
#include "coff/coff_parse.c"
#include "pe/pe.c"
#include "elf/elf.c"
#include "gnu/gnu.c"
#include "gnu/gnu_parse.c"
#include "elf/elf_parse.c"
#include "elf/elf_dump.c"
#include "codeview/codeview.c"
#include "codeview/codeview_parse.c"
#include "msf/msf.c"
#include "msf/msf_parse.c"
#include "pdb/pdb.c"
#include "pdb/pdb_parse.c"
#include "pdb/pdb_stringize.c"
#include "dwarf/dwarf_inc.c"
#include "eh_frame/eh_frame.c"
#include "eh_frame/eh_frame_dump.c"
#include "unwind/unwind_inc.c"
#include "rdi_from_coff/rdi_from_coff.c"
#include "rdi_from_elf/rdi_from_elf.c"
#include "rdi_from_codeview/rdi_from_codeview.c"
#include "rdi_from_pdb/rdi_from_pdb.c"
#include "rdi_from_dwarf/rdi_from_dwarf.c"
#include "radbin/radbin.c"
#include "arch/arch_inc.c"
#include "dbg_info/dbg_info.c"
#include "disasm/disasm_inc.c"
#include "stap/stap_parse.c"
#include "demon/demon_inc.c"
#include "dbg_server/dbg_server.c"
#include "eval/eval_inc.c"
#include "eval2/eval2.c"
#include "dbg_engine/dbg_engine_inc.c"
#include "eval_visualization/eval_visualization_inc.c"

#include "dapd_json.h"

////////////////////////////////
//~ Host State

typedef struct DAPD_State DAPD_State;
struct DAPD_State
{
  // stdin queue (one entry per line, or per DAP message body)
  Arena *arena;
  Mutex mutex;
  String8List lines;
  B32 stdin_closed;
  
  // io
  HANDLE in;
  HANDLE out;
  B32 dap_mode;
  U64 seq;

  // cancellation (stdin thread -> main thread)
  volatile U64 cancel_req_id;
  U64 cancelled_reqs[64];
  U64 cancelled_req_count;
};

global DAPD_State dapd = {0};
global HANDLE dapd_wake = 0;

typedef struct DAPD_BpSrc DAPD_BpSrc;
struct DAPD_BpSrc
{
  String8 path;
  String8 expr;
  U64 line;
  U64 id;
  String8 condition;
  String8 hit_cond;
  String8 log_msg;
  U64 hits;
  D_BreakpointFlags data_flags; // nonzero: data breakpoint at expr, data_size bytes
  U64 data_size;
  B32 is_inst;
  B32 verified;
  U64 resolved_line;
  U64 resolved_vaddr;
  U64 thread_filter[32];
  U64 thread_filter_count;
};

#define DAPD_MAX_BREAKPOINTS 1024
#define DAPD_MAX_FRAMES 4096
#define DAPD_MAX_VARS 8192
#define DAPD_MAX_LOCATIONS 4096
#define DAPD_VAR_REF_BASE     (1<<20)
#define DAPD_AUTOS_REF_BASE   (1<<27)
#define DAPD_GLOBALS_REF_BASE (1<<28)
#define DAPD_REG_REF_BASE     (1<<29)
#define DAPD_MAX_CHILDREN 256

typedef struct DAPD_OutChunk DAPD_OutChunk;
struct DAPD_OutChunk
{
  DAPD_OutChunk *next;
  U64 size;
  U8 data[1];
};

typedef struct DAPD_OutPipe DAPD_OutPipe;
struct DAPD_OutPipe
{
  HANDLE pipe;
  HANDLE stop_ev;
  HANDLE thread;
  CRITICAL_SECTION lock;
  B32 lock_inited;
  DAPD_OutChunk *head;
  DAPD_OutChunk *tail;
  volatile LONG eof;
  char path[MAX_PATH];
  char *category;
};

typedef struct DAPD_Session DAPD_Session;
typedef struct DAPD_CachedLocal DAPD_CachedLocal;
struct DAPD_CachedLocal
{
  String8 name;
  String8 inline_val;
  String8 type;
  U64 ref;
  B32 changed;
  B32 inline_ok;
};

struct DAPD_Session
{
  Arena *arena;
  D_Target target;
  String8 launch_exe;
  String8 launch_args;
  String8List launch_env;
  U64 auto_out_budget;
  D_CmdKind last_step_kind;
  B32 last_stop_no_line;
  String8 launch_cwd;
  B32 have_target;
  B32 launched;
  B32 stop_on_entry;
  
  DAPD_BpSrc bp_srcs[DAPD_MAX_BREAKPOINTS];
  U64 bp_src_count;
  D_BreakpointArray bps;
  B32 bps_dirty;
  U64 next_bp_id;
  
  D_Handle selected_thread;
  D_PathMapArray path_maps;
  String8List symbol_paths;
  B32 auto_download_symbols;
  D_TargetArray no_targets;
  U64 exception_filters[(D_ExceptionCodeKind_COUNT+63)/64];
  U32 exception_custom_codes[64];
  U64 exception_custom_count;
  B32 exception_allow_unknown;
  struct
  {
    B32 valid;
    U64 thread_id;
    U32 code;
    D_ExceptionKind kind;
    U64 rip;
    U64 fault_vaddr;
  } last_exc;
  
  // frame ids handed out to the client; valid until the target resumes
  struct { U64 thread; U64 frame; } frame_table[DAPD_MAX_FRAMES];
  U64 frame_count;
  U64 goto_vaddrs[8];
  U64 goto_count;
  U32 attach_pid;
  B32 attach_resumed;
  String8 launch_stdin;
  char in_path[MAX_PATH];
  U32 value_radix;
  B32 natvis_skip_pdb;
  B32 natvis_hot_reload;
  U64 natvis_hot_reload_last_us;
  // expandable variables: variablesReference = DAPD_VAR_REF_BASE + index, holding the expression to expand
  Arena *var_arena;
  struct { U64 frame_id; String8 expr; S64 parent; B32 raw; B32 viz; U64 slice_count; } var_table[DAPD_MAX_VARS];
  U64 var_count;
  // valueLocationReference table (1-based indices); valid until the target resumes
  struct { D_Handle process; U64 vaddr; } loc_table[DAPD_MAX_LOCATIONS];
  U64 loc_count;
  
  // debuggee stdout/stderr are streamed over named pipes
  DAPD_OutPipe out_pipe;
  DAPD_OutPipe err_pipe;
  U64 pipe_gen;
  B32 pending_restart;

  // async progress, cancellation, and perf telemetry
  B32 client_supports_progress;
  U64 active_req_seq;
  struct { U64 entity_id; U64 start_us; B32 active; B32 sym_reported; B32 timed_out; } rdi_progress[1024];
  U64 rdi_progress_count;
  U64 stop_gen;
  struct { U64 key_hash; U64 val_hash; U64 stop_gen; B32 changed; } delta_table[2048];
  struct { U64 id; U64 call_vaddr; U64 target_vaddr; } step_in_targets[64];
  U64 step_in_target_count;
  struct { B32 pending; String8 proc_name; String8 type_name; B32 is_float; B32 is_f64; B32 is_signed; U64 byte_size; } pending_ret;
  struct { B32 valid; String8 proc_name; String8 type_name; String8 value; U64 raw_u64; } ret_val;
  struct { U64 id; U64 addr; String8 type_name; } obj_ids[64];
  U64 obj_id_count;
  D_Handle single_thread_frozen[2048];
  U64 single_thread_frozen_count;
  U64 flagged_threads[512];
  U64 flagged_thread_count;
  struct
  {
    U64 step_issue_us;
    B32 step_pending;
    F64 last_stop_ms;
    F64 last_step_ms;
    F64 last_unwind_ms;
    F64 last_natvis_eval_ms;
    U64 loaded_modules;
    U64 loaded_rdi_count;
    U64 pending_pdb_conversions;
  } perf;
  Arena *inline_src_arena;
  String8 inline_src_path;
  U64 inline_src_mtime;
  String8 inline_src_data;
  E_Cache *stop_eval_cache;
  U64 locals_cache_frame;
  DAPD_CachedLocal locals_cache[128];
  U64 locals_cache_count;
};

global DAPD_Session ses = {0};

internal D_Entity *
rd_ctrl_entity_from_eval_space(E_Space space)
{
  D_Entity *entity = &d_entity_nil;
  if(space.kind == D_EvalSpaceKind_Entity)
  {
    D_Handle handle;
    handle.server_id       = (U32)((space.u64s[0] & 0xffffffff00000000ull) >> 32);
    handle.controller_kind = (U32)((space.u64s[0] & 0x00000000ffffffffull) >> 0);
    handle.entity_id       = space.u64s[1];
    entity = d_entity_from_handle(handle);
  }
  return entity;
}

internal String8List
rd_possible_overrides_from_file_path(Arena *arena, String8 file_path)
{
  String8List result = {0};
  str8_list_push(arena, &result, file_path);
  return result;
}

internal void
dapd_queue_push(String8 message)
{
  MutexScope(dapd.mutex)
  {
    str8_list_push(dapd.arena, &dapd.lines, push_str8_copy(dapd.arena, message));
  }
  SetEvent(dapd_wake);
}

internal B32
dapd_read_exact(U8 *buf, U64 size)
{
  U64 done = 0;
  while(done < size)
  {
    DWORD got = 0;
    if(!ReadFile(dapd.in, buf + done, (DWORD)Min(size - done, MB(1)), &got, 0) || got == 0)
    {
      return 0;
    }
    done += got;
  }
  return 1;
}

internal void
dapd_cancel_record(U64 req_id)
{
  if(req_id == 0) { return; }
  ins_atomic_u64_eval_assign(&dapd.cancel_req_id, req_id);
  MutexScope(dapd.mutex)
  {
    if(dapd.cancelled_req_count < ArrayCount(dapd.cancelled_reqs))
    {
      dapd.cancelled_reqs[dapd.cancelled_req_count++] = req_id;
    }
    else
    {
      MemoryCopy(dapd.cancelled_reqs, dapd.cancelled_reqs + 1, sizeof(U64) * (ArrayCount(dapd.cancelled_reqs) - 1));
      dapd.cancelled_reqs[ArrayCount(dapd.cancelled_reqs) - 1] = req_id;
    }
  }
}

internal B32
dapd_cancel_consume(U64 req_id)
{
  B32 found = 0;
  MutexScope(dapd.mutex)
  {
    for EachIndex(i, dapd.cancelled_req_count)
    {
      if(dapd.cancelled_reqs[i] == req_id)
      {
        found = 1;
        dapd.cancelled_reqs[i] = dapd.cancelled_reqs[--dapd.cancelled_req_count];
        break;
      }
    }
  }
  return found;
}

internal B32
dapd_active_cancelled(void)
{
  return ses.active_req_seq != 0 && ins_atomic_u64_eval(&dapd.cancel_req_id) == ses.active_req_seq;
}

internal void
dapd_stdin_thread(void *p)
{
  ThreadNameF("dapd_stdin");
  Arena *arena = arena_alloc();
  if(dapd.dap_mode)
  {
    //- dap: "Content-Length: N\r\n\r\n<N bytes>" framing
    for(;;)
    {
      U64 content_length = 0;
      B32 ok = 1;
      for(;;)
      {
        char header[512];
        U64 header_size = 0;
        for(;;)
        {
          U8 c = 0;
          if(!dapd_read_exact(&c, 1)) { ok = 0; break; }
          if(c == '\n') { break; }
          if(c != '\r' && header_size < sizeof(header)-1) { header[header_size++] = (char)c; }
        }
        if(!ok || header_size == 0) { break; }
        header[header_size] = 0;
        if(_strnicmp(header, "Content-Length:", 15) == 0)
        {
          content_length = (U64)_strtoui64(header + 15, 0, 10);
        }
      }
      if(!ok || content_length == 0 || content_length > MB(64)) { break; }
      Temp temp = temp_begin(arena);
      U8 *body = push_array_no_zero(arena, U8, content_length);
      if(!dapd_read_exact(body, content_length)) { break; }
      String8 msg = str8(body, content_length);
      if(str8_find_needle(msg, 0, s("\"cancel\""), 0) < msg.size)
      {
        DJ_Node *req = dj_parse(arena, msg);
        if(req != 0 && str8_match(dj_str(req, "command"), s("cancel"), 0))
        {
          dapd_cancel_record(dj_u64(dj_get(req, "arguments"), "requestId", 0));
        }
      }
      dapd_queue_push(msg);
      temp_end(temp);
    }
  }
  else
  {
    //- dap: line mode
    U8 buf[4096];
    U8 *line = push_array_no_zero(arena, U8, MB(1));
    U64 line_size = 0;
    for(;;)
    {
      DWORD got = 0;
      if(!ReadFile(dapd.in, buf, sizeof(buf), &got, 0) || got == 0)
      {
        break;
      }
      for(DWORD idx = 0; idx < got; idx += 1)
      {
        if(buf[idx] == '\n')
        {
          U64 size = line_size;
          if(size > 0 && line[size-1] == '\r')
          {
            size -= 1;
          }
          dapd_queue_push(str8(line, size));
          line_size = 0;
        }
        else if(line_size < MB(1))
        {
          line[line_size] = buf[idx];
          line_size += 1;
        }
      }
    }
  }
  MutexScope(dapd.mutex)
  {
    dapd.stdin_closed = 1;
  }
  SetEvent(dapd_wake);
}

////////////////////////////////
//~ Output

internal void
dapd_write_out(String8 string)
{
  U64 done = 0;
  while(done < string.size)
  {
    DWORD wrote = 0;
    if(!WriteFile(dapd.out, string.str + done, (DWORD)Min(string.size - done, MB(1)), &wrote, 0) || wrote == 0)
    {
      break;
    }
    done += wrote;
  }
}

// line mode: one JSON object per line. unused in DAP mode, where stdout is the protocol channel.
internal void dapd_dap_event(Arena *arena, char *name, String8 body);

internal void
dapd_emit(char *fmt, ...)
{
  if(dapd.dap_mode)
  {
    return;
  }
  Temp scratch = scratch_begin(0, 0);
  va_list args;
  va_start(args, fmt);
  String8 string = push_str8fv(scratch.arena, fmt, args);
  va_end(args);
  dapd_write_out(push_str8f(scratch.arena, "%S\n", string));
  scratch_end(scratch);
}

internal U64
dapd_now_us(void)
{
  static LARGE_INTEGER freq = {0};
  if(freq.QuadPart == 0) { QueryPerformanceFrequency(&freq); }
  LARGE_INTEGER now;
  QueryPerformanceCounter(&now);
  return (U64)(now.QuadPart * 1000000 / freq.QuadPart);
}

internal void
dapd_log(char *dir, String8 text)
{
  static HANDLE log = 0;
  if(log == 0)
  {
    char path[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("RADDBG_DAPD_LOG", path, sizeof(path));
    log = (n != 0 && n < sizeof(path)) ? CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ|FILE_SHARE_WRITE, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0) : INVALID_HANDLE_VALUE;
  }
  if(log != INVALID_HANDLE_VALUE)
  {
    Temp scratch = scratch_begin(0, 0);
    String8 line = push_str8f(scratch.arena, "%I64u %s %S\r\n", dapd_now_us(), dir, text);
    DWORD wrote = 0;
    WriteFile(log, line.str, (DWORD)line.size, &wrote, 0);
    scratch_end(scratch);
  }
}

internal void
dapd_send_dap(Arena *arena, String8 json)
{
  dapd_log("<-", json);
  dapd_write_out(push_str8f(arena, "Content-Length: %I64u\r\n\r\n%S", json.size, json));
}

internal String8
dapd_json_escape(Arena *arena, String8 string)
{
  String8List out = {0};
  for(U64 idx = 0; idx < string.size; idx += 1)
  {
    U8 c = string.str[idx];
    if(c == '"' || c == '\\')
    {
      str8_list_pushf(arena, &out, "\\%c", c);
    }
    else if(c < 0x20)
    {
      str8_list_pushf(arena, &out, "\\u%04x", c);
    }
    else if(c < 0x80)
    {
      str8_list_pushf(arena, &out, "%c", c);
    }
    else
    {
      // debuggee memory can hold arbitrary bytes; clients reject invalid UTF-8
      U64 len = (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
      B32 valid = len != 0 && idx + len <= string.size;
      for(U64 k = 1; valid && k < len; k += 1)
      {
        valid = (string.str[idx + k] & 0xC0) == 0x80;
      }
      if(valid)
      {
        str8_list_push(arena, &out, str8(string.str + idx, len));
        idx += len - 1;
      }
      else
      {
        str8_list_push(arena, &out, str8_lit("\\ufffd"));
      }
    }
  }
  return str8_list_join(arena, &out, 0);
}

////////////////////////////////
//~ Source Locations

internal String8 dapd_normalize_path(Arena *arena, String8 path);

internal String8
dapd_map_src_to_dst(Arena *arena, String8 file_path)
{
  if(ses.path_maps.count == 0 || file_path.size == 0) { return file_path; }
  String8 norm = dapd_normalize_path(arena, file_path);
  for EachIndex(i, ses.path_maps.count)
  {
    D_PathMap *m = &ses.path_maps.v[i];
    if(m->src.size == 0 || norm.size < m->src.size) { continue; }
    if(str8_match(str8_prefix(norm, m->src.size), m->src, StringMatchFlag_CaseInsensitive) &&
       (norm.size == m->src.size || norm.str[m->src.size] == '/'))
    {
      return push_str8f(arena, "%S%S", m->dst, str8_skip(norm, m->src.size));
    }
  }
  return file_path;
}

internal U64
dapd_resolve_code_vaddr(D_Entity *process, U64 vaddr)
{
  if(process == &d_entity_nil || vaddr == 0) { return vaddr; }
  U8 thunk[5] = {0};
  if(d_process_read(process->handle, r1u64(vaddr, vaddr + 5), thunk) && thunk[0] == 0xE9)
  {
    S32 rel = 0;
    MemoryCopy(&rel, thunk + 1, sizeof(rel));
    U64 target = vaddr + 5 + (U64)(S64)rel;
    if(d_module_from_process_vaddr(process, target) != &d_entity_nil)
    {
      return target;
    }
  }
  return vaddr;
}

internal B32
dapd_line_col_from_vaddr(Arena *arena, D_Entity *process, U64 vaddr, String8 *file_out, S64 *line_out, S64 *col_out)
{
  D_Entity *module = d_module_from_process_vaddr(process, vaddr);
  if(module == &d_entity_nil)
  {
    return 0;
  }
  U64 voff = d_voff_from_vaddr(module, vaddr);
  D_Entity *dbg_path = d_entity_child_from_kind(module, D_EntityKind_DebugInfoPath);
  DI_Key dbgi_key = d_dbgi_key_from_debug_info_path(dbg_path);
  D_LineList lines = d_lines_from_dbgi_key_path_voff(arena, dbgi_key, dbg_path->string, voff);
  if(lines.count == 0)
  {
    return 0;
  }
  *file_out = dapd_map_src_to_dst(arena, lines.first->v.file_path);
  *line_out = lines.first->v.pt.line;
  if(col_out != 0) { *col_out = lines.first->v.pt.column; }
  return 1;
}

internal B32
dapd_line_from_vaddr(Arena *arena, D_Entity *process, U64 vaddr, String8 *file_out, S64 *line_out)
{
  return dapd_line_col_from_vaddr(arena, process, vaddr, file_out, line_out, 0);
}

// true when the module containing vaddr has parsed debug info
internal B32
dapd_vaddr_has_debug_info(D_Entity *process, U64 vaddr)
{
  D_Entity *module = d_module_from_process_vaddr(process, vaddr);
  if(module == &d_entity_nil)
  {
    return 0;
  }
  Access *access = access_open();
  RDI_Parsed *rdi = di_rdi_from_key(access, d_dbgi_key_from_module(module), 0, 0);
  B32 result = (rdi != 0 && rdi != &rdi_parsed_nil);
  access_close(access);
  return result;
}
 
////////////////////////////////
//~ Inspection Sessions (call stack + evaluation context for one stopped thread)

typedef struct DAPD_Inspect DAPD_Inspect;
struct DAPD_Inspect
{
  Access *access;
  E_Cache *cache;
  D_Entity *thread;
  D_Entity *process;
  D_CallStack call_stack;
  U64 unwind_count;
  D_Entity *module;
  RDI_Parsed *rdi;
  U64 voff;
};

global DAPD_Inspect *dapd_inspect = 0;

internal E_Space
dapd_eval_space_from_entity(D_Entity *entity)
{
  E_Space space = {0};
  if(entity != &d_entity_nil)
  {
    space = e_space_make(D_EvalSpaceKind_Entity);
    space.u64s[0] = (((U64)entity->handle.server_id) << 32) | (((U64)entity->handle.controller_kind) << 0);
    space.u64s[1] = entity->handle.entity_id;
  }
  return space;
}

internal U64
dapd_eval_space_gen(E_Space space)
{
  return d_mem_gen();
}

internal B32
dapd_eval_space_read(E_Space space, void *out, E_SpaceRangeInfo *out_range_info, Rng1U64 range)
{
  B32 result = 0;
  if(space.kind == D_EvalSpaceKind_Entity && dapd_inspect != 0)
  {
    Temp scratch = scratch_begin(0, 0);
    D_Entity *entity = rd_ctrl_entity_from_eval_space(space);
    if(entity->kind == D_EntityKind_Process)
    {
      D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(scratch.arena, entity->handle, range, 1, now_time_us()+2000000);
      if(slice.data.size == dim_1u64(range))
      {
        MemoryCopy(out, slice.data.str, slice.data.size);
        result = 1;
      }
    }
    else if(entity->kind == D_EntityKind_Thread)
    {
      D_CallStack *cs = &dapd_inspect->call_stack;
      U64 frame_idx = e_interpret_ctx != 0 ? e_interpret_ctx->reg_unwind_count : 0;
      if(frame_idx < cs->concrete_frames_count)
      {
        ARCH_Info *arch_info = arch_info_from_arch(entity->arch);
        Rng1U64 legal_range = r1u64(0, arch_info->reg_block_size);
        Rng1U64 read_range = intersect_1u64(legal_range, range);
        U64 read_size = dim_1u64(read_range);
        MemoryCopy(out, (U8 *)cs->concrete_frames[frame_idx]->regs + read_range.min, read_size);
        result = (read_size == dim_1u64(range));
      }
    }
    scratch_end(scratch);
  }
  return result;
}

internal U64
dapd_frame_rip(DAPD_Inspect *in, U64 frame_idx)
{
  ARCH_Info *arch_info = arch_info_from_arch(in->thread->arch);
  return arch_ip_from_reg_block(arch_info, in->call_stack.concrete_frames[frame_idx]->regs);
}

// Fetches the fresh call stack of `thread`. The engine's own lookup serves a stale stack
// right after a resume; a debugger client needs the fresh one.
internal B32
dapd_call_stack_fetch(Access *access, D_Entity *thread, D_CallStack *out)
{
  D_Handle handle = thread->handle;
  AC_Artifact artifact = ac_artifact_from_key(access, str8_struct(&handle), d_call_stack_artifact_create, d_call_stack_artifact_destroy, now_time_us()+3000000,
                                              .gen = d_mem_gen() + d_reg_gen(),
                                              .evict_threshold_us = 10000000,
                                              .flags = AC_Flag_HighPriority|AC_Flag_WaitForFresh);
  if(artifact.u64[1] != 0)
  {
    MemoryCopyStruct(out, (D_CallStack *)artifact.u64[1]);
  }
  return out->concrete_frames_count != 0;
}

// Sets up the thread-local evaluation context for `frame_idx` of `thread`.
// Returns 0 (with `error_out` set) if the stack is unavailable.
internal B32
dapd_inspect_begin(Arena *arena, DAPD_Inspect *in, D_Entity *thread, U64 frame_idx, char **error_out)
{
  MemoryZeroStruct(in);
  in->access = access_open();
  in->thread = thread;
  in->process = d_entity_ancestor_from_kind(thread, D_EntityKind_Process);
  in->unwind_count = frame_idx;
  if(!dapd_call_stack_fetch(in->access, thread, &in->call_stack))
  {
    *error_out = "call stack unavailable";
    access_close(in->access);
    return 0;
  }
  if(frame_idx >= in->call_stack.concrete_frames_count)
  {
    *error_out = "frame index out of range";
    access_close(in->access);
    return 0;
  }
  
  U64 rip_vaddr = dapd_frame_rip(in, frame_idx);
  in->module = d_module_from_process_vaddr(in->process, rip_vaddr);
  in->voff = d_voff_from_vaddr(in->module, rip_vaddr);
  U64 scope_voff = (frame_idx > 0 && in->voff > 0) ? in->voff-1 : in->voff;
  
  //- dap: debug infos & modules
  D_EntityArray modules = d_entity_array_from_kind(D_EntityKind_Module);
  U64 count = Max(1, modules.count);
  E_DbgInfo *dbg_infos = push_array(arena, E_DbgInfo, count);
  E_DbgInfo *dbg_info_primary = &e_dbg_info_nil;
  E_String2NumMap *dbg_info_from_name_map = push_array(arena, E_String2NumMap, 1);
  dbg_info_from_name_map[0] = e_string2num_map_make(arena, count*2);
  E_Module *eval_modules = push_array(arena, E_Module, count);
  E_Module *module_primary = &e_module_nil;
  E_String2NumMap *module_from_name_map = push_array(arena, E_String2NumMap, 1);
  module_from_name_map[0] = e_string2num_map_make(arena, count*2);
  for EachIndex(idx, modules.count)
  {
    D_Entity *m = modules.v[idx];
    DI_Key key = d_dbgi_key_from_module(m);
    B32 primary = (m == in->module);
    RDI_Parsed *rdi = di_rdi_from_key(in->access, key, 1, primary ? now_time_us()+3000000 : 0);
    String8 dbg_path = d_entity_child_from_kind(m, D_EntityKind_DebugInfoPath)->string;
    dbg_infos[idx].dbgi_key = key;
    dbg_infos[idx].rdi = rdi;
    dbg_infos[idx].name = dbg_path;
    e_string2num_map_insert(arena, dbg_info_from_name_map, dbg_path, idx+1);
    e_string2num_map_insert(arena, dbg_info_from_name_map, str8_skip_last_slash(dbg_path), idx+1);
    eval_modules[idx].arch = m->arch;
    eval_modules[idx].dbg_info_num = (U32)(idx+1);
    eval_modules[idx].vaddr_range = m->vaddr_range;
    eval_modules[idx].space = dapd_eval_space_from_entity(d_entity_ancestor_from_kind(m, D_EntityKind_Process));
    eval_modules[idx].name = m->string;
    e_string2num_map_insert(arena, module_from_name_map, m->string, idx+1);
    e_string2num_map_insert(arena, module_from_name_map, str8_skip_last_slash(m->string), idx+1);
    if(primary)
    {
      dbg_info_primary = &dbg_infos[idx];
      module_primary = &eval_modules[idx];
      in->rdi = rdi;
    }
  }
  
  //- dap: contexts
  if(ses.stop_eval_cache == 0)
  {
    ses.stop_eval_cache = e_cache_alloc();
  }
  in->cache = ses.stop_eval_cache;
  e_select_cache(in->cache);
  E_BaseCtx *base = push_array(arena, E_BaseCtx, 1);
  base->thread_ip_voff = scope_voff;
  base->thread_reg_space = dapd_eval_space_from_entity(thread);
  base->thread_process_space = dapd_eval_space_from_entity(in->process);
  base->thread_arch = thread->arch;
  base->thread_unwind_count = frame_idx;
  base->dbg_infos = dbg_infos;
  base->dbg_infos_count = count;
  base->primary_dbg_info = dbg_info_primary;
  base->dbg_info_from_name_map = dbg_info_from_name_map;
  base->modules = eval_modules;
  base->modules_count = count;
  base->primary_module = module_primary;
  base->module_from_name_map = module_from_name_map;
  base->space_gen = dapd_eval_space_gen;
  base->space_read = dapd_eval_space_read;
  e_select_base_ctx(base);
  
  E_IRCtx *ir = push_array(arena, E_IRCtx, 1);
  ir->regs_map = d_string2reg_from_arch(thread->arch);
  ir->locals_map = e_push_locals_map_from_rdi_voff(arena, dbg_info_primary->rdi, scope_voff);
  ir->member_map = e_push_member_map_from_rdi_voff(arena, dbg_info_primary->rdi, scope_voff);
  ir->macro_map = push_array(arena, E_String2ExprMap, 1);
  ir->macro_map[0] = e_string2expr_map_make(arena, 64);
  ir->auto_hook_map = push_array(arena, E_AutoHookMap, 1);
  ir->auto_hook_map[0] = e_auto_hook_map_make(arena, 64);
  e_select_ir_ctx(ir);
  
  E_InterpretCtx *interp = push_array(arena, E_InterpretCtx, 1);
  interp->primary_space = module_primary->space;
  interp->reg_arch = thread->arch;
  interp->reg_space = base->thread_reg_space;
  interp->reg_unwind_count = frame_idx;
  interp->module_base = push_array(arena, U64, 1);
  interp->module_base[0] = in->module->vaddr_range.min;
  interp->frame_base = push_array(arena, U64, 1);
  interp->tls_base = push_array(arena, U64, 1);
  interp->tls_base[0] = d_cached_tls_vaddr_from_thread_module(thread->handle, in->module->handle, now_time_us()+1000000, 0);
  interp->cfa = in->call_stack.concrete_frames[frame_idx]->cfa;
  e_select_interpret_ctx(interp, dbg_info_primary->rdi, scope_voff);
  
  dapd_inspect = in;
#if DAP_DIVERGENCE
  e_di_match_wait_us = 2000000;
#endif
  return 1;
}

internal void
dapd_inspect_end(DAPD_Inspect *in)
{
  dapd_inspect = 0;
  access_close(in->access);
}

internal void
dapd_invalidate_eval_cache(void)
{
  if(ses.stop_eval_cache != 0)
  {
    e_cache_release(ses.stop_eval_cache);
    ses.stop_eval_cache = 0;
  }
  ses.locals_cache_frame = 0;
  ses.locals_cache_count = 0;
}

internal String8
dapd_proc_symbol_from_voff(Arena *arena, RDI_Parsed *rdi, U64 voff)
{
  String8 sym = {0};
  if(rdi != &rdi_parsed_nil)
  {
    U64 scope_idx = rdi_vmap_idx_from_section_kind_voff(rdi, RDI_SectionKind_ScopeVMap, voff);
    RDI_Scope *scope = rdi_element_from_name_idx(rdi, Scopes, scope_idx);
    if(scope->proc_idx != 0)
    {
      RDI_Symbol *proc = rdi_element_from_name_idx(rdi, Procedures, scope->proc_idx);
      U64 size = 0;
      U8 *str = rdi_string_from_idx(rdi, proc->name_string_idx, &size);
      String8 name = str8(str, size);
      U64 base_voff = rdi_first_voff_from_procedure(rdi, proc);
      U64 delta = (voff >= base_voff) ? (voff - base_voff) : 0;
      sym = delta ? push_str8f(arena, "%S+0x%I64x", name, delta) : push_str8_copy(arena, name);
    }
  }
  return sym;
}

internal String8
dapd_proc_name_from_voff(Arena *arena, RDI_Parsed *rdi, U64 voff)
{
  String8 name = {0};
  if(rdi != &rdi_parsed_nil)
  {
    U64 scope_idx = rdi_vmap_idx_from_section_kind_voff(rdi, RDI_SectionKind_ScopeVMap, voff);
    RDI_Scope *scope = rdi_element_from_name_idx(rdi, Scopes, scope_idx);
    if(scope->proc_idx != 0)
    {
      RDI_Symbol *proc = rdi_element_from_name_idx(rdi, Procedures, scope->proc_idx);
      U64 size = 0;
      U8 *str = rdi_string_from_idx(rdi, proc->name_string_idx, &size);
      name = push_str8_copy(arena, str8(str, size));
    }
  }
  return name;
}

#define DAPD_UNWRAP_FLAGS (E_TypeUnwrapFlag_Modifiers|E_TypeUnwrapFlag_Aliases|E_TypeUnwrapFlag_Meta|E_TypeUnwrapFlag_Lenses)

// Output cap for generic value formatting; element iteration stops once reached, so lower caps are cheaper.
global U64 dapd_value_string_cap = 512;

internal String8
dapd_value_string_ex(Arena *arena, E_Eval eval, B32 disable_addr)
{
  if(eval.msgs.max_kind != E_MsgKind_Null || eval.irtree.msgs.max_kind != E_MsgKind_Null)
  {
    E_MsgList *msgs = eval.msgs.max_kind != E_MsgKind_Null ? &eval.msgs : &eval.irtree.msgs;
    return push_str8f(arena, "<error: %S>", msgs->first != 0 ? msgs->first->text : s("evaluation failed"));
  }
  E_TypeKey base = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
  B32 is_array = (e_type_kind_from_key(base) == E_TypeKind_Array);
  EV_StringParams params = {0};
  params.flags = EV_StringFlag_ReadOnlyDisplayRules;
  if(disable_addr || is_array)
  {
    params.flags |= EV_StringFlag_DisableAddresses;
  }
  else
  {
    params.flags |= EV_StringFlag_AddressesBeforeContent;
  }
  params.radix = ses.value_radix != 0 ? ses.value_radix : 10;
  params.limit_strings = 1;
  params.limit_strings_size = 256;
  return ev_value_string_from_eval(arena, &params, eval, dapd_value_string_cap);
}

internal String8
dapd_value_string(Arena *arena, E_Eval eval)
{
  return dapd_value_string_ex(arena, eval, 0);
}

////////////////////////////////
//~ Inspection Commands

internal D_Entity *
dapd_thread_from_id(U64 id, D_Handle selected)
{
  if(id == 0)
  {
    return d_entity_from_handle(selected);
  }
  D_EntityArray threads = d_entity_array_from_kind(D_EntityKind_Thread);
  for EachIndex(idx, threads.count)
  {
    if(threads.v[idx]->id == id || threads.v[idx]->handle.entity_id == id)
    {
      return threads.v[idx];
    }
  }
  return &d_entity_nil;
}

internal void
dapd_cmd_threads(Arena *arena, D_Handle selected)
{
  String8List out = {0};
  D_EntityArray threads = d_entity_array_from_kind(D_EntityKind_Thread);
  for EachIndex(idx, threads.count)
  {
    D_Entity *t = threads.v[idx];
    String8 name = dapd_json_escape(arena, t->string);
    str8_list_pushf(arena, &out, "%s{\"id\":%I64u,\"tid\":%I64u,\"name\":\"%S\"}", idx ? "," : "", t->handle.entity_id, t->id, name);
  }
  String8 joined = str8_list_join(arena, &out, 0);
  dapd_emit("{\"event\":\"threads\",\"selected\":%I64u,\"threads\":[%S]}", selected.entity_id, joined);
}

internal void
dapd_reset_frames(void)
{
  ses.frame_count = 0;
  ses.var_count = 0;
  ses.loc_count = 0;
  ses.step_in_target_count = 0;
  ses.last_exc.valid = 0;
  dapd_invalidate_eval_cache();
  if(ses.var_arena != 0)
  {
    arena_clear(ses.var_arena);
  }
}

internal void
dapd_single_thread_freeze_siblings(D_Entity *thread)
{
  D_Entity *process = d_entity_ancestor_from_kind(thread, D_EntityKind_Process);
  D_EntityArray threads = d_entity_array_from_kind(D_EntityKind_Thread);
  for EachIndex(idx, threads.count)
  {
    D_Entity *t = threads.v[idx];
    if(t == thread || t->is_frozen) { continue; }
    if(process != &d_entity_nil && d_entity_ancestor_from_kind(t, D_EntityKind_Process) != process) { continue; }
    if(ses.single_thread_frozen_count < ArrayCount(ses.single_thread_frozen))
    {
      ses.single_thread_frozen[ses.single_thread_frozen_count++] = t->handle;
      d_cmd(D_CmdKind_FreezeThread, .entity = t->handle);
    }
  }
}

internal void
dapd_single_thread_thaw_siblings(void)
{
  for EachIndex(idx, ses.single_thread_frozen_count)
  {
    d_cmd(D_CmdKind_ThawThread, .entity = ses.single_thread_frozen[idx]);
  }
  ses.single_thread_frozen_count = 0;
}

internal U64
dapd_frame_id(U64 thread_id, U64 frame_idx)
{
  for EachIndex(idx, ses.frame_count)
  {
    if(ses.frame_table[idx].thread == thread_id && ses.frame_table[idx].frame == frame_idx)
    {
      return idx+1;
    }
  }
  if(ses.frame_count >= DAPD_MAX_FRAMES)
  {
    return 0;
  }
  ses.frame_table[ses.frame_count].thread = thread_id;
  ses.frame_table[ses.frame_count].frame = frame_idx;
  ses.frame_count += 1;
  return ses.frame_count;
}

internal B32
dapd_stack_json(Arena *arena, D_Entity *thread, U64 start, U64 levels, String8 *json_out, U64 *total_out, char **error_out)
{
  DAPD_Inspect in = {0};
  if(thread == &d_entity_nil) { *error_out = "no such thread"; return 0; }
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  // only the call stack is needed here; skip building the evaluation context
  in.access = access_open();
  in.thread = thread;
  in.process = d_entity_ancestor_from_kind(thread, D_EntityKind_Process);
  U64 unwind_begin_us = dapd_now_us();
  if(!dapd_call_stack_fetch(in.access, thread, &in.call_stack))
  {
    *error_out = "call stack unavailable";
    access_close(in.access);
    return 0;
  }
  ses.perf.last_unwind_ms = (F64)(dapd_now_us() - unwind_begin_us) / 1000.0;
  U64 frame_count = in.call_stack.concrete_frames_count;
  U64 end = (levels == 0) ? frame_count : Min(frame_count, start + levels);
  *total_out = frame_count;
  String8List out = {0};
  for(U64 idx = Min(start, frame_count); idx < end; idx += 1)
  {
    if(dapd_active_cancelled())
    {
      *error_out = "cancelled";
      access_close(in.access);
      return 0;
    }
    U64 rip = dapd_frame_rip(&in, idx);
    D_Entity *module = d_module_from_process_vaddr(in.process, rip);
    U64 voff = d_voff_from_vaddr(module, rip);
    // A software breakpoint (int3 / __debugbreak) reports rip one past the trap, which can land on the next
    // statement; like Visual Studio, attribute frame 0 to the trapping instruction.
    B32 after_trap = (idx == 0 && ses.last_exc.valid && ses.last_exc.code == 0x80000003 &&
                      (ses.last_exc.rip == rip || ses.last_exc.rip + 1 == rip));
    B32 look_back = (idx > 0 || after_trap);
    U64 lookup_voff = (look_back && voff > 0) ? voff-1 : voff;
    DI_Key key = d_dbgi_key_from_module(module);
    RDI_Parsed *rdi = di_rdi_from_key(in.access, key, 1, 0);
    String8 name = dapd_proc_name_from_voff(arena, rdi, lookup_voff);
    if(name.size == 0) { name = push_str8f(arena, "0x%I64x", rip); }
    String8 file = {0};
    S64 line = 0;
    B32 has_line = dapd_line_from_vaddr(arena, in.process, (look_back ? rip-1 : rip), &file, &line);
    String8 source = {0};
    if(has_line)
    {
      source = push_str8f(arena, "\"source\":{\"name\":\"%S\",\"path\":\"%S\"},",
                          dapd_json_escape(arena, str8_skip_last_slash(file)), dapd_json_escape(arena, file));
    }
    B32 non_user = sf_is_non_user_code(name, module->string, has_line ? file : s(""));
    str8_list_pushf(arena, &out, "%s{\"id\":%I64u,\"index\":%I64u,\"name\":\"%S\",\"module\":\"%S\",\"rip\":\"0x%I64x\",\"instructionPointerReference\":\"0x%I64x\",%S\"file\":\"%S\",\"line\":%I64d,\"column\":%I64d,\"isExternal\":%s}",
                    idx > start ? "," : "", dapd_frame_id(thread->id, idx), (U64)idx, dapd_json_escape(arena, name),
                    dapd_json_escape(arena, str8_skip_last_slash(module->string)),
                    rip, rip, source, dapd_json_escape(arena, has_line ? file : s("")), has_line ? line : 0, (S64)(has_line ? 1 : 0),
                    non_user ? "true" : "false");
  }
  *json_out = str8_list_join(arena, &out, 0);
  access_close(in.access);
  return 1;
}

internal B32
dapd_thread_is_flagged(U64 thread_id)
{
  for EachIndex(idx, ses.flagged_thread_count)
  {
    if(ses.flagged_threads[idx] == thread_id) { return 1; }
  }
  return 0;
}

typedef struct DAPD_PStackTidNode DAPD_PStackTidNode;
struct DAPD_PStackTidNode
{
  DAPD_PStackTidNode *next;
  U64 tids[16];
  U64 count;
};

typedef struct DAPD_PStackNode DAPD_PStackNode;
struct DAPD_PStackNode
{
  U64 id;
  U64 parent_id;
  U64 key_u64;
  U64 rip;
  U64 lookup_rip;
  U64 sample_thread_id;
  U64 sample_frame_idx;
  DAPD_PStackTidNode *tid_first;
  DAPD_PStackTidNode *tid_last;
  U64 thread_count;
  String8 name;
  String8 module_name;
  String8 file;
  S64 line;
  B32 has_line;
  B32 is_external;
};

internal void
dapd_pstack_add_tid(Arena *arena, DAPD_PStackNode *node, U64 tid)
{
  if(node->tid_last == 0 || node->tid_last->count >= ArrayCount(node->tid_last->tids))
  {
    DAPD_PStackTidNode *chunk = push_array(arena, DAPD_PStackTidNode, 1);
    if(node->tid_last) { node->tid_last->next = chunk; }
    else { node->tid_first = chunk; }
    node->tid_last = chunk;
  }
  node->tid_last->tids[node->tid_last->count++] = tid;
  node->thread_count += 1;
}

internal B32
dapd_parallel_stacks_json(Arena *arena, DJ_Node *args, String8 *body_out, char **error_out)
{
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  U64 t0_us = dapd_now_us();

  U64 max_depth = dj_u64(args, "maxDepth", 64);
  if(max_depth == 0) { max_depth = 64; }
  if(max_depth > 512) { max_depth = 512; }
  U64 max_threads = dj_u64(args, "maxThreads", 2048);
  if(max_threads == 0) { max_threads = 2048; }
  String8 filter = dj_str(args, "filter");
  String8 group_by = dj_str(args, "groupBy");
  B32 include_external = dj_bool(args, "includeExternal", 1);
  B32 collapse_external = dj_bool(args, "collapseExternalRuns", 1);
  B32 group_module = str8_match(group_by, s("module"), 0);
  B32 group_top = str8_match(group_by, s("topFunction"), 0);

  D_EntityArray all_threads = d_entity_array_from_kind(D_EntityKind_Thread);
  U64 total_threads = all_threads.count;
  D_Entity **sampled = push_array(arena, D_Entity *, Min(total_threads, max_threads));
  U64 sampled_count = 0;
  for EachIndex(idx, total_threads)
  {
    if(sampled_count >= max_threads) { break; }
    D_Entity *t = all_threads.v[idx];
    if(str8_match(filter, s("flagged"), 0) && !dapd_thread_is_flagged(t->id)) { continue; }
    if(str8_match(filter, s("unfrozen"), 0) && t->is_frozen) { continue; }
    if(str8_match(filter, s("selected"), 0) && !MemoryMatchStruct(&t->handle, &ses.selected_thread)) { continue; }
    sampled[sampled_count++] = t;
  }

  Access *access = access_open();
  U64 stack_gen = d_mem_gen() + d_reg_gen();
  // Kick off parallel unwinding across artifact cache workers before collecting results.
  for EachIndex(ti, sampled_count)
  {
    D_Handle h = sampled[ti]->handle;
    ac_artifact_from_key(access, str8_struct(&h), d_call_stack_artifact_create, d_call_stack_artifact_destroy, 0,
                         .gen = stack_gen, .evict_threshold_us = 10000000, .flags = AC_Flag_HighPriority);
  }

  U64 node_cap = Max(256, Min((U64)65536, sampled_count * 16));
  DAPD_PStackNode *nodes = push_array(arena, DAPD_PStackNode, node_cap);
  U64 node_count = 0; // 1-based ids stored at nodes[1..node_count]
  U64 ht_cap = 1;
  while(ht_cap < node_cap * 2) { ht_cap <<= 1; }
  U64 ht_mask = ht_cap - 1;
  U64 *ht = push_array(arena, U64, ht_cap);
  U64 *leaf_node_ids = push_array(arena, U64, sampled_count);

  for EachIndex(ti, sampled_count)
  {
    if(dapd_active_cancelled())
    {
      access_close(access);
      *error_out = "cancelled";
      return 0;
    }
    D_Entity *t = sampled[ti];
    D_Entity *proc = d_entity_ancestor_from_kind(t, D_EntityKind_Process);
    ARCH_Info *arch_info = arch_info_from_arch(t->arch);
    D_CallStack cs = {0};
    if(!dapd_call_stack_fetch(access, t, &cs) || cs.concrete_frames_count == 0)
    {
      continue;
    }
    U64 depth = (group_module || group_top) ? 1 : Min(cs.concrete_frames_count, max_depth);
    U64 parent_id = 0;
    for(U64 step = 0; step < depth; step += 1)
    {
      U64 fidx = (depth - 1) - step;
      U64 rip = arch_ip_from_reg_block(arch_info, cs.concrete_frames[fidx]->regs);
      U64 lookup_rip = (fidx > 0 && rip > 0) ? rip - 1 : rip;
      U64 key_u64 = lookup_rip;
      if(group_module)
      {
        D_Entity *mod = d_module_from_process_vaddr(proc, rip);
        key_u64 = mod != &d_entity_nil ? mod->handle.entity_id : 0;
      }

      U64 h = (parent_id * 11400714819323198485ull) ^ (key_u64 * 14029467366897019727ull);
      U64 slot = h & ht_mask;
      U64 found_id = 0;
      for EachIndex(probe, ht_cap)
      {
        U64 cand = ht[slot];
        if(cand == 0) { break; }
        if(nodes[cand].parent_id == parent_id && nodes[cand].key_u64 == key_u64)
        {
          found_id = cand;
          break;
        }
        slot = (slot + 1) & ht_mask;
      }
      if(found_id == 0)
      {
        if(node_count + 1 >= node_cap) { break; }
        found_id = ++node_count;
        DAPD_PStackNode *n = &nodes[found_id];
        n->id = found_id;
        n->parent_id = parent_id;
        n->key_u64 = key_u64;
        n->rip = rip;
        n->lookup_rip = lookup_rip;
        n->sample_thread_id = t->id;
        n->sample_frame_idx = fidx;
        ht[slot] = found_id;
      }
      dapd_pstack_add_tid(arena, &nodes[found_id], t->id);
      parent_id = found_id;
    }
    leaf_node_ids[ti] = parent_id;
  }

  // Symbolize once per unique DAG node.
  D_Entity *proc0 = sampled_count > 0 ? d_entity_ancestor_from_kind(sampled[0], D_EntityKind_Process) : &d_entity_nil;
  for(U64 nid = 1; nid <= node_count; nid += 1)
  {
    if(dapd_active_cancelled())
    {
      access_close(access);
      *error_out = "cancelled";
      return 0;
    }
    DAPD_PStackNode *n = &nodes[nid];
    D_Entity *mod = d_module_from_process_vaddr(proc0, n->rip);
    n->module_name = str8_skip_last_slash(mod->string);
    if(group_module)
    {
      n->name = n->module_name.size ? n->module_name : push_str8f(arena, "0x%I64x", n->rip);
    }
    else
    {
      U64 voff = d_voff_from_vaddr(mod, n->rip);
      U64 lookup_voff = (n->sample_frame_idx > 0 && voff > 0) ? voff - 1 : voff;
      DI_Key key = d_dbgi_key_from_module(mod);
      RDI_Parsed *rdi = di_rdi_from_key(access, key, 1, 0);
      n->name = dapd_proc_name_from_voff(arena, rdi, lookup_voff);
      if(n->name.size == 0) { n->name = push_str8f(arena, "0x%I64x", n->rip); }
      n->has_line = dapd_line_from_vaddr(arena, proc0, n->lookup_rip, &n->file, &n->line);
    }
    n->is_external = !n->has_line;
  }
  access_close(access);

  // Filter / collapse external runs while preserving tree connectivity.
  U64 *eff_id = push_array(arena, U64, node_count + 1);
  B32 *emit_node = push_array(arena, B32, node_count + 1);
  for(U64 nid = 1; nid <= node_count; nid += 1)
  {
    DAPD_PStackNode *n = &nodes[nid];
    U64 pid = n->parent_id;
    if(!include_external && n->is_external)
    {
      eff_id[nid] = eff_id[pid];
      emit_node[nid] = 0;
    }
    else if(collapse_external && n->is_external && pid != 0 && nodes[pid].is_external && n->thread_count == nodes[pid].thread_count)
    {
      eff_id[nid] = eff_id[pid];
      emit_node[nid] = 0;
    }
    else
    {
      eff_id[nid] = nid;
      emit_node[nid] = 1;
    }
  }

  String8List nodes_json = {0};
  B32 first_node = 1;
  for(U64 nid = 1; nid <= node_count; nid += 1)
  {
    if(!emit_node[nid]) { continue; }
    DAPD_PStackNode *n = &nodes[nid];
    String8List tids_json = {0};
    B32 first_tid = 1;
    for(DAPD_PStackTidNode *c = n->tid_first; c != 0; c = c->next)
    {
      for EachIndex(k, c->count)
      {
        str8_list_pushf(arena, &tids_json, "%s%I64u", first_tid ? "" : ",", c->tids[k]);
        first_tid = 0;
      }
    }
    String8 src_json = str8_zero();
    if(n->has_line)
    {
      src_json = push_str8f(arena, "\"source\":{\"name\":\"%S\",\"path\":\"%S\"},",
                            dapd_json_escape(arena, str8_skip_last_slash(n->file)),
                            dapd_json_escape(arena, n->file));
    }
    U64 sample_fid = dapd_frame_id(n->sample_thread_id, n->sample_frame_idx);
    str8_list_pushf(arena, &nodes_json,
                    "%s{\"id\":%I64u,\"parentId\":%I64u,\"name\":\"%S\",\"module\":\"%S\",%S\"line\":%I64d,"
                    "\"instructionPointerReference\":\"0x%I64x\",\"isExternal\":%s,\"threadIds\":[%S],"
                    "\"threadCount\":%I64u,\"sampleFrameId\":%I64u}",
                    first_node ? "" : ",", n->id, eff_id[n->parent_id],
                    dapd_json_escape(arena, n->name), dapd_json_escape(arena, n->module_name),
                    src_json, n->has_line ? n->line : (S64)0, n->rip,
                    n->is_external ? "true" : "false", str8_list_join(arena, &tids_json, 0),
                    n->thread_count, sample_fid);
    first_node = 0;
  }

  String8List threads_json = {0};
  for EachIndex(ti, sampled_count)
  {
    D_Entity *t = sampled[ti];
    String8 name = t->string.size != 0 ? t->string : push_str8f(arena, "Thread %I64u", (U64)t->id);
    U64 leaf = leaf_node_ids[ti] <= node_count ? eff_id[leaf_node_ids[ti]] : 0;
    str8_list_pushf(arena, &threads_json,
                    "%s{\"id\":%I64u,\"name\":\"%S\",\"frozen\":%s,\"flagged\":%s,\"leafNodeId\":%I64u}",
                    ti ? "," : "", t->id, dapd_json_escape(arena, name),
                    t->is_frozen ? "true" : "false",
                    dapd_thread_is_flagged(t->id) ? "true" : "false", leaf);
  }

  F64 elapsed_ms = (F64)(dapd_now_us() - t0_us) / 1000.0;
  *body_out = push_str8f(arena,
                         "\"stopId\":%I64u,\"totalThreads\":%I64u,\"sampledThreads\":%I64u,\"elapsedMs\":%.3f,"
                         "\"nodes\":[%S],\"threads\":[%S]",
                         ses.stop_gen, total_threads, sampled_count, elapsed_ms,
                         str8_list_join(arena, &nodes_json, 0),
                         str8_list_join(arena, &threads_json, 0));
  return 1;
}

internal void
dapd_cmd_stack(Arena *arena, D_Entity *thread)
{
  String8 json = {0};
  U64 total = 0;
  char *error = 0;
  if(!dapd_stack_json(arena, thread, 0, 0, &json, &total, &error)) { dapd_emit("{\"event\":\"error\",\"message\":\"%s\"}", error); return; }
  dapd_emit("{\"event\":\"stack\",\"thread\":%I64u,\"frames\":[%S]}", thread->handle.entity_id, json);
}

internal B32
dapd_eval_has_error(E_Eval eval)
{
  return eval.msgs.max_kind != E_MsgKind_Null || eval.irtree.msgs.max_kind != E_MsgKind_Null;
}

internal B32
dapd_type_is_text_element(E_TypeKey key)
{
  E_TypeKind kind = e_type_kind_from_key(e_type_key_unwrap(key, DAPD_UNWRAP_FLAGS));
  return kind == E_TypeKind_Char8 || kind == E_TypeKind_UChar8;
}

#include "dapd_natvis.h"
#include "dapd_stepfilter.h"
#include "dapd_pdb.h"

// A variablesReference maps to a var_table entry. Entries with a parent are evaluated relative
// to the parent's value (`$` is the parent), which lets natvis items live in node contexts.
internal U64
dapd_entry_new(U64 frame_id, S64 parent, String8 expr, B32 raw)
{
  if(ses.var_count >= DAPD_MAX_VARS) { return max_U64; }
  U64 idx = ses.var_count++;
  ses.var_table[idx].frame_id = frame_id;
  ses.var_table[idx].expr = push_str8_copy(ses.var_arena, expr);
  ses.var_table[idx].parent = parent;
  ses.var_table[idx].raw = raw;
  ses.var_table[idx].viz = 0;
  ses.var_table[idx].slice_count = 0;
  return idx;
}

internal E_Eval dapd_entry_eval(U64 idx);
internal B32 dapd_str_is_bare_hex(String8 text);

internal E_Eval
dapd_eval_rel(String8 expr, S64 parent)
{
  if(parent < 0) { return e_eval_from_string(expr); }
  return e_eval_wrap(dapd_entry_eval((U64)parent), expr);
}

internal E_Eval
dapd_entry_eval(U64 idx)
{
  return dapd_eval_rel(ses.var_table[idx].expr, ses.var_table[idx].parent);
}

internal B32
dapd_type_is_expandable(E_TypeKey key);

internal B32
dapd_natvis_expandable(Arena *arena, E_Eval eval)
{
  NvMatch m = {0};
  return nv_type_is_record(eval.irtree.type_key) && nv_find_type(arena, eval.irtree.type_key, &m, 0) &&
         (dx_child(m.type->node, "Expand") != 0 || dx_child(m.type->node, "SmartPointer") != 0);
}

internal String8
dapd_display_value(Arena *arena, E_Eval eval, B32 raw, String8 fmt)
{
  if(raw || dapd_eval_has_error(eval)) { return dapd_value_string(arena, eval); }
  NvCtx c = {0};
  return nv_value_text(arena, &c, eval, fmt, 0);
}

internal B32
dapd_type_is_expandable(E_TypeKey key)
{
  E_TypeKey base = e_type_key_unwrap(key, DAPD_UNWRAP_FLAGS);
  switch(e_type_kind_from_key(base))
  {
    default:{}break;
    case E_TypeKind_Struct:
    case E_TypeKind_Class:
    case E_TypeKind_Union:
    {
      return e_type_data_members_from_key__cached(base).count != 0;
    }
    case E_TypeKind_Array:
    {
      return !dapd_type_is_text_element(e_type_key_direct(base)) && e_type_from_key(base)->count != 0;
    }
    case E_TypeKind_Ptr:
    {
      E_TypeKey target = e_type_key_unwrap(e_type_key_direct(base), DAPD_UNWRAP_FLAGS);
      E_TypeKind target_kind = e_type_kind_from_key(target);
      return !(target_kind == E_TypeKind_Void || target_kind == E_TypeKind_Function || target_kind == E_TypeKind_Null || dapd_type_is_text_element(target));
    }
  }
  return 0;
}

// One DAP variable. Needs an active inspection. Expandable values get a variablesReference.
internal B32
dapd_eval_memory_ref(E_Eval eval, U64 *addr_out)
{
  E_TypeKey base = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
  if(e_type_kind_from_key(base) == E_TypeKind_Ptr)
  {
    U64 ptr = e_value_eval_from_eval(eval).value.u64;
    if(ptr != 0) { *addr_out = ptr; return 1; }
  }
  if(eval.irtree.mode == E_Mode_Offset &&
     rd_ctrl_entity_from_eval_space(eval.space)->kind == D_EntityKind_Process &&
     eval.value.u64 != 0)
  {
    *addr_out = eval.value.u64;
    return 1;
  }
  return 0;
}

internal U64
dapd_loc_ref_new(D_Entity *process, U64 vaddr)
{
  if(process == &d_entity_nil || vaddr == 0) { return 0; }
  for EachIndex(i, ses.loc_count)
  {
    if(d_handle_match(ses.loc_table[i].process, process->handle) && ses.loc_table[i].vaddr == vaddr)
    {
      return i + 1;
    }
  }
  if(ses.loc_count >= DAPD_MAX_LOCATIONS) { return 0; }
  U64 idx = ses.loc_count++;
  ses.loc_table[idx].process = process->handle;
  ses.loc_table[idx].vaddr = vaddr;
  return idx + 1;
}

internal U64
dapd_eval_value_loc_ref(E_Eval eval)
{
  E_TypeKey base = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
  if(e_type_kind_from_key(base) != E_TypeKind_Ptr) { return 0; }
  E_TypeKey target = e_type_key_unwrap(e_type_key_direct(base), DAPD_UNWRAP_FLAGS);
  if(e_type_kind_from_key(target) != E_TypeKind_Function) { return 0; }
  U64 ptr = e_value_eval_from_eval(eval).value.u64;
  if(ptr == 0 || dapd_inspect == 0 || dapd_inspect->process == &d_entity_nil) { return 0; }
  if(d_module_from_process_vaddr(dapd_inspect->process, ptr) == &d_entity_nil) { return 0; }
  return dapd_loc_ref_new(dapd_inspect->process, ptr);
}

internal String8
dapd_eval_edit_value(Arena *arena, E_Eval eval, B32 *is_readonly_out)
{
  *is_readonly_out = 1;
  E_TypeKey base = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
  E_TypeKind kind = e_type_kind_from_key(base);
  U64 size = e_type_byte_size_from_key(base);
  D_Entity *space_entity = rd_ctrl_entity_from_eval_space(eval.space);
  if(eval.irtree.mode != E_Mode_Offset || space_entity->kind != D_EntityKind_Process)
  {
    return str8_zero();
  }
  if(!(e_type_kind_is_basic_or_enum(kind) || e_type_kind_is_pointer_or_ref(kind)) || size == 0 || size > 8)
  {
    return str8_zero();
  }
  *is_readonly_out = 0;
  if(e_type_kind_is_pointer_or_ref(kind))
  {
    U64 ptr = e_value_eval_from_eval(eval).value.u64;
    return push_str8f(arena, "0x%I64x", ptr);
  }
  EV_StringParams params = {0};
  params.radix = ses.value_radix != 0 ? ses.value_radix : 10;
  return ev_value_string_from_eval(arena, &params, eval, 128);
}

internal void
dapd_eval_child_counts(Arena *arena, E_Eval eval, B32 raw, U64 *indexed_out, U64 *named_out)
{
  *indexed_out = 0;
  *named_out = 0;
  E_TypeKey base = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
  E_TypeKind kind = e_type_kind_from_key(base);
  if(kind == E_TypeKind_Array)
  {
    *indexed_out = e_type_from_key(base)->count;
  }
  else if(kind == E_TypeKind_Ptr)
  {
    *named_out = 1;
  }
  else if(kind == E_TypeKind_Struct || kind == E_TypeKind_Class || kind == E_TypeKind_Union)
  {
    NvMatch m = {0};
    if(!raw && nv_find_type(arena, eval.irtree.type_key, &m, 0))
    {
      nv_child_counts(arena, eval, &m, indexed_out, named_out);
    }
    else
    {
      E_MemberArray members = e_type_data_members_from_key__cached(base);
      for EachIndex(i, members.count)
      {
        if(members.v[i].name.size != 0) { *named_out += 1; }
      }
    }
  }
}

internal String8
dapd_eval_name_str(Arena *arena, String8 expr, S64 parent)
{
  if(parent < 0 || (U64)parent >= ses.var_count)
  {
    return expr;
  }
  String8 pexpr = dapd_eval_name_str(arena, ses.var_table[parent].expr, ses.var_table[parent].parent);
  String8List out = {0};
  for(U64 i = 0; i < expr.size; i += 1)
  {
    if(expr.str[i] == '$')
    {
      str8_list_pushf(arena, &out, "(%S)", pexpr);
    }
    else
    {
      str8_list_push(arena, &out, str8_substr(expr, r1u64(i, i + 1)));
    }
  }
  return str8_list_join(arena, &out, 0);
}

internal B32
dapd_delta_check(U64 frame_id, String8 eval_name, String8 value)
{
  if(ses.stop_gen == 0 || eval_name.size == 0) { return 0; }
  U64 frame_sig = 0;
  if(frame_id > 0 && frame_id <= ses.frame_count)
  {
    frame_sig = ses.frame_table[frame_id - 1].thread * 0x9e3779b97f4a7c15ull ^ ses.frame_table[frame_id - 1].frame;
  }
  U64 key_hash = u64_hash_from_str8(eval_name) ^ frame_sig;
  if(key_hash == 0) { key_hash = 1; }
  U64 val_hash = u64_hash_from_str8(value);
  U64 mask = ArrayCount(ses.delta_table) - 1;
  U64 base = key_hash & mask;
  U64 empty_slot = max_U64;
  for(U64 probe = 0; probe < 16; probe += 1)
  {
    U64 idx = (base + probe) & mask;
    if(ses.delta_table[idx].key_hash == key_hash)
    {
      if(ses.delta_table[idx].stop_gen == ses.stop_gen)
      {
        return ses.delta_table[idx].changed;
      }
      B32 changed = (ses.delta_table[idx].val_hash != val_hash);
      ses.delta_table[idx].val_hash = val_hash;
      ses.delta_table[idx].stop_gen = ses.stop_gen;
      ses.delta_table[idx].changed = changed;
      return changed;
    }
    if(ses.delta_table[idx].key_hash == 0 && empty_slot == max_U64)
    {
      empty_slot = idx;
    }
  }
  U64 dst = (empty_slot != max_U64) ? empty_slot : base;
  ses.delta_table[dst].key_hash = key_hash;
  ses.delta_table[dst].val_hash = val_hash;
  ses.delta_table[dst].stop_gen = ses.stop_gen;
  ses.delta_table[dst].changed = 0;
  return 0;
}

internal String8
dapd_var_item_ex(Arena *arena, U64 frame_id, String8 name, String8 expr, S64 parent, B32 raw, String8 fmt, B32 first, DAPD_CachedLocal *cache_out)
{
  E_Eval eval = dapd_eval_rel(expr, parent);
  B32 failed = dapd_eval_has_error(eval);
  String8 value = dapd_display_value(arena, eval, raw, fmt);
  String8 type = e_type_string_from_key(arena, eval.irtree.type_key);
  U64 ref = 0;
  U64 indexed = 0, named = 0, mem_addr = 0, val_loc_ref = 0;
  B32 has_mem = 0;
  B32 is_readonly = 1;
  String8 edit_val = {0};
  if(!failed)
  {
    if(dapd_type_is_expandable(eval.irtree.type_key) || (!raw && dapd_natvis_expandable(arena, eval)))
    {
      U64 idx = dapd_entry_new(frame_id, parent, expr, raw);
      if(idx != max_U64) { ref = DAPD_VAR_REF_BASE + idx; }
    }
    has_mem = dapd_eval_memory_ref(eval, &mem_addr);
    val_loc_ref = dapd_eval_value_loc_ref(eval);
    edit_val = dapd_eval_edit_value(arena, eval, &is_readonly);
    dapd_eval_child_counts(arena, eval, raw, &indexed, &named);
  }
  String8 eval_name = dapd_eval_name_str(arena, expr, parent);
  B32 changed = !failed && dapd_delta_check(frame_id, eval_name, value);
  if(cache_out != 0 && !failed)
  {
    if(ses.var_arena == 0) { ses.var_arena = arena_alloc(); }
    E_TypeKey base = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
    E_TypeKind kind = e_type_kind_from_key(base);
    String8 iv = nv_strip_leading_addr(value);
    B32 inline_ok = iv.size != 0 && !(kind == E_TypeKind_Ptr && dapd_str_is_bare_hex(iv));
    cache_out->name = push_str8_copy(ses.var_arena, name);
    cache_out->inline_val = inline_ok ? push_str8_copy(ses.var_arena, iv) : str8_zero();
    cache_out->type = push_str8_copy(ses.var_arena, type);
    cache_out->ref = ref;
    cache_out->changed = changed;
    cache_out->inline_ok = inline_ok;
  }
  String8List extra = {0};
  if(eval_name.size != 0) { str8_list_pushf(arena, &extra, ",\"evaluateName\":\"%S\"", dapd_json_escape(arena, eval_name)); }
  if(has_mem)             { str8_list_pushf(arena, &extra, ",\"memoryReference\":\"0x%I64x\"", mem_addr); }
  if(val_loc_ref != 0)    { str8_list_pushf(arena, &extra, ",\"valueLocationReference\":%I64u", val_loc_ref); }
  if(indexed != 0)        { str8_list_pushf(arena, &extra, ",\"indexedVariables\":%I64u", indexed); }
  if(named != 0)          { str8_list_pushf(arena, &extra, ",\"namedVariables\":%I64u", named); }
  if(!failed && is_readonly)
  {
    str8_list_push(arena, &extra, s(",\"presentationHint\":{\"attributes\":[\"readOnly\"]}"));
  }
  else if(!failed && edit_val.size != 0)
  {
    str8_list_pushf(arena, &extra, ",\"editValue\":\"%S\"", dapd_json_escape(arena, edit_val));
  }
  if(changed)             { str8_list_push(arena, &extra, s(",\"changed\":true")); }
  return push_str8f(arena, "%s{\"name\":\"%S\",\"value\":\"%S\",\"type\":\"%S\",\"variablesReference\":%I64u%S}", first ? "" : ",",
                    dapd_json_escape(arena, name), dapd_json_escape(arena, value), dapd_json_escape(arena, type), ref,
                    str8_list_join(arena, &extra, 0));
}

internal String8
dapd_var_item(Arena *arena, U64 frame_id, String8 name, String8 expr, S64 parent, B32 raw, String8 fmt, B32 first)
{
  return dapd_var_item_ex(arena, frame_id, name, expr, parent, raw, fmt, first, 0);
}

internal B32
dapd_ident_char(U8 c)
{
  return char_is_alpha(c) || char_is_digit(c, 10) || c == '_';
}

internal B32
dapd_line_contains_ident(String8 line, String8 ident)
{
  if(ident.size == 0 || line.size < ident.size) { return 0; }
  for(U64 i = 0; i + ident.size <= line.size; i += 1)
  {
    if(MemoryMatch(line.str + i, ident.str, ident.size))
    {
      B32 left_ok = (i == 0) || !dapd_ident_char(line.str[i - 1]);
      B32 right_ok = (i + ident.size == line.size) || !dapd_ident_char(line.str[i + ident.size]);
      if(left_ok && right_ok) { return 1; }
    }
  }
  return 0;
}

internal B32
dapd_str_is_bare_hex(String8 text)
{
  if(text.size < 3 || text.str[0] != '0' || (text.str[1] != 'x' && text.str[1] != 'X')) { return 0; }
  for(U64 i = 2; i < text.size; i += 1)
  {
    if(!char_is_digit(text.str[i], 16)) { return 0; }
  }
  return 1;
}

internal B32
dapd_inline_value_format(Arena *arena, E_Eval eval, String8 *out_val)
{
  E_TypeKey base = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
  E_TypeKind kind = e_type_kind_from_key(base);
  if(kind == E_TypeKind_Ptr && e_value_eval_from_eval(eval).value.u64 == 0)
  {
    *out_val = s("NULL");
    return 1;
  }
  // Inline hints are truncated to ~80 chars by clients, so don't iterate elements past that.
  U64 prev_cap = dapd_value_string_cap;
  dapd_value_string_cap = 128;
  String8 val = dapd_display_value(arena, eval, 0, s("na"));
  dapd_value_string_cap = prev_cap;
  if(kind == E_TypeKind_Ptr && (val.size == 0 || dapd_str_is_bare_hex(val)))
  {
    return 0;
  }
  *out_val = val;
  return val.size != 0;
}

internal B32
dapd_inline_item_push(Arena *arena, U64 frame_id, U64 line, String8 expr, U64 max_val_len, String8List *out)
{
  for EachIndex(i, expr.size)
  {
    if(expr.str[i] == '(') { return 0; }
  }
  E_Eval eval = e_eval_from_string(expr);
  if(dapd_eval_has_error(eval)) { return 0; }
  String8 value = {0};
  if(!dapd_inline_value_format(arena, eval, &value)) { return 0; }
  B32 changed = dapd_delta_check(frame_id, expr, value);
  if(max_val_len != 0 && value.size > max_val_len)
  {
    value = push_str8f(arena, "%S...", str8_prefix(value, max_val_len > 3 ? max_val_len - 3 : max_val_len));
  }
  String8 type = e_type_string_from_key(arena, eval.irtree.type_key);
  U64 ref = 0;
  if(dapd_type_is_expandable(eval.irtree.type_key) || dapd_natvis_expandable(arena, eval))
  {
    U64 idx = dapd_entry_new(frame_id, -1, expr, 0);
    if(idx != max_U64) { ref = DAPD_VAR_REF_BASE + idx; }
  }
  str8_list_pushf(arena, out, "%s{\"line\":%I64u,\"name\":\"%S\",\"value\":\"%S\",\"type\":\"%S\",\"changed\":%s,\"variablesReference\":%I64u}",
                  out->node_count ? "," : "", line, dapd_json_escape(arena, expr), dapd_json_escape(arena, value),
                  dapd_json_escape(arena, type), changed ? "true" : "false", ref);
  return 1;
}

internal void
dapd_children_into(Arena *arena, U64 entry_idx, U64 start, U64 count, String8 filter, String8List *out, int depth)
{
  U64 frame_id = ses.var_table[entry_idx].frame_id;
  S64 parent = ses.var_table[entry_idx].parent;
  B32 raw = ses.var_table[entry_idx].raw;
  String8 expr = ses.var_table[entry_idx].expr;
  B32 chain = parent >= 0;
  B32 want_indexed = (filter.size == 0 || str8_match(filter, s("indexed"), 0));
  B32 want_named = (filter.size == 0 || str8_match(filter, s("named"), 0));
  U64 limit = (count != 0) ? count : DAPD_MAX_CHILDREN;
  E_Eval eval = dapd_entry_eval(entry_idx);
  String8 none = {0};
  U64 slice_count = ses.var_table[entry_idx].slice_count;
  if(slice_count != 0)
  {
    if(!want_indexed) { return; }
    U64 lo = Min(start, slice_count);
    U64 hi = Min(slice_count, lo + limit);
    for(U64 idx = lo; idx < hi; idx += 1)
    {
      if((idx & 63) == 0 && dapd_active_cancelled()) { break; }
      String8 child = chain ? push_str8f(arena, "$[%I64u]", idx) : push_str8f(arena, "(%S)[%I64u]", expr, idx);
      str8_list_push(arena, out, dapd_var_item(arena, frame_id, push_str8f(arena, "[%I64u]", idx), child, chain ? (S64)entry_idx : -1, 0, none, out->node_count == 0));
    }
    return;
  }
  if(!raw && depth < 4 && nv_type_is_record(eval.irtree.type_key))
  {
    NvMatch m = {0};
    NvItemList items = {0};
    items.skip = start;
    items.cap = limit;
    B32 hide_raw = 0;
    if(nv_find_type(arena, eval.irtree.type_key, &m, 0) && nv_expand(arena, eval, &m, &items, &hide_raw))
    {
      ses.var_table[entry_idx].viz = 1;
      for(NvItem *it = items.first; it != 0; it = it->next)
      {
        if(dapd_active_cancelled()) { return; }
        if(it->synthetic)
        {
          str8_list_pushf(arena, out, "%s{\"name\":\"%S\",\"value\":\"%S\",\"type\":\"\",\"variablesReference\":0}", out->node_count ? "," : "",
                          dapd_json_escape(arena, it->name), dapd_json_escape(arena, it->value));
        }
        else if(it->expanded)
        {
          U64 sub = dapd_entry_new(frame_id, (S64)entry_idx, it->expr, 0);
          if(sub != max_U64) { dapd_children_into(arena, sub, 0, count, filter, out, depth + 1); }
        }
        else
        {
          S64 item_parent = (S64)entry_idx;
          if(it->ctx.size != 0)
          {
            U64 helper = dapd_entry_new(frame_id, item_parent, it->ctx, 0);
            if(helper == max_U64) { break; }
            item_parent = (S64)helper;
          }
          str8_list_push(arena, out, dapd_var_item(arena, frame_id, it->name, it->expr, item_parent, 0, it->fmt, out->node_count == 0));
        }
      }
      if(items.more && count == 0 && start == 0)
      {
        str8_list_pushf(arena, out, "%s{\"name\":\"[more...]\",\"value\":\"\",\"type\":\"\",\"variablesReference\":0}", out->node_count ? "," : "");
      }
      if(!hide_raw && want_named && start == 0)
      {
        U64 raw_idx = dapd_entry_new(frame_id, parent, expr, 1);
        if(raw_idx != max_U64)
        {
          str8_list_pushf(arena, out, "%s{\"name\":\"[Raw View]\",\"value\":\"\",\"type\":\"\",\"variablesReference\":%I64u}", out->node_count ? "," : "", DAPD_VAR_REF_BASE + raw_idx);
        }
      }
      return;
    }
  }
  E_TypeKey base = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
  switch(e_type_kind_from_key(base))
  {
    default:{}break;
    case E_TypeKind_Struct:
    case E_TypeKind_Class:
    case E_TypeKind_Union:
    {
      if(!want_named) { break; }
      E_MemberArray members = e_type_data_members_from_key__cached(base);
      U64 seen = 0;
      U64 emitted = 0;
      for(U64 idx = 0; idx < members.count && emitted < limit; idx += 1)
      {
        if(members.v[idx].name.size == 0) { continue; }
        if(seen < start) { seen += 1; continue; }
        seen += 1;
        String8 child = chain ? push_str8f(arena, "$.%S", members.v[idx].name) : push_str8f(arena, "(%S).%S", expr, members.v[idx].name);
        str8_list_push(arena, out, dapd_var_item(arena, frame_id, members.v[idx].name, child, chain ? (S64)entry_idx : -1, 0, none, out->node_count == 0));
        emitted += 1;
      }
    }break;
    case E_TypeKind_Array:
    {
      if(!want_indexed) { break; }
      U64 total = e_type_from_key(base)->count;
      U64 lo = Min(start, total);
      U64 hi = Min(total, lo + limit);
      for(U64 idx = lo; idx < hi; idx += 1)
      {
        if((idx & 63) == 0 && dapd_active_cancelled()) { break; }
        String8 child = chain ? push_str8f(arena, "$[%I64u]", idx) : push_str8f(arena, "(%S)[%I64u]", expr, idx);
        str8_list_push(arena, out, dapd_var_item(arena, frame_id, push_str8f(arena, "[%I64u]", idx), child, chain ? (S64)entry_idx : -1, 0, none, out->node_count == 0));
      }
    }break;
    case E_TypeKind_Ptr:
    {
      if(!want_named || start > 0) { break; }
      String8 child = chain ? s("*$") : push_str8f(arena, "*(%S)", expr);
      str8_list_push(arena, out, dapd_var_item(arena, frame_id, s("*"), child, chain ? (S64)entry_idx : -1, 0, none, 1));
    }break;
  }
}

internal B32
dapd_children_json(Arena *arena, D_Entity *thread, U64 frame_idx, U64 entry_idx, U64 start, U64 count, String8 filter, String8 *json_out, char **error_out)
{
  DAPD_Inspect in = {0};
  if(thread == &d_entity_nil) { *error_out = "no such thread"; return 0; }
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  if(!dapd_inspect_begin(arena, &in, thread, frame_idx, error_out)) { return 0; }
  String8List out = {0};
  dapd_children_into(arena, entry_idx, start, count, filter, &out, 0);
  *json_out = str8_list_join(arena, &out, 0);
  dapd_inspect_end(&in);
  return 1;
}

internal B32
dapd_locals_json(Arena *arena, D_Entity *thread, U64 frame_idx, String8 *json_out, char **error_out)
{
  DAPD_Inspect in = {0};
  if(thread == &d_entity_nil) { *error_out = "no such thread"; return 0; }
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  if(!dapd_inspect_begin(arena, &in, thread, frame_idx, error_out)) { return 0; }
  RDI_Parsed *rdi = in.rdi;
  String8List out = {0};
  if(rdi != 0 && rdi != &rdi_parsed_nil)
  {
    U64 scope_voff = (frame_idx > 0 && in.voff > 0) ? in.voff-1 : in.voff;
    String8List seen = {0};
    U64 scope_idx = rdi_vmap_idx_from_section_kind_voff(rdi, RDI_SectionKind_ScopeVMap, scope_voff);
    B32 first = 1;
    U64 fid = dapd_frame_id(thread->id, frame_idx);
    ses.locals_cache_frame = fid;
    ses.locals_cache_count = 0;
    for(RDI_Scope *scope = rdi_element_from_name_idx(rdi, Scopes, scope_idx);
        scope_idx != 0;
        scope_idx = scope->parent_scope_idx, scope = rdi_element_from_name_idx(rdi, Scopes, scope_idx))
    {
      U32 opl = scope->local_first + scope->local_count;
      for(U32 local_idx = scope->local_first; local_idx < opl; local_idx += 1)
      {
        RDI_Symbol *local = rdi_element_from_name_idx(rdi, LocalVariables, local_idx);
        U64 name_size = 0;
        U8 *name_str = rdi_string_from_idx(rdi, local->name_string_idx, &name_size);
        String8 name = str8(name_str, name_size);
        B32 shadowed = 0;
        for(String8Node *n = seen.first; n != 0; n = n->next)
        {
          if(str8_match(n->string, name, 0)) { shadowed = 1; break; }
        }
        if(shadowed || name.size == 0) { continue; }
        str8_list_push(arena, &seen, name);
        DAPD_CachedLocal *slot = (ses.locals_cache_count < ArrayCount(ses.locals_cache)) ? &ses.locals_cache[ses.locals_cache_count] : 0;
        if(slot != 0) { MemoryZeroStruct(slot); }
        str8_list_push(arena, &out, dapd_var_item_ex(arena, fid, name, name, -1, 0, str8_zero(), first, slot));
        if(slot != 0 && slot->name.size != 0) { ses.locals_cache_count += 1; }
        first = 0;
      }
    }
  }
  if(frame_idx == 0 && ses.ret_val.valid)
  {
    B32 first = (out.node_count == 0);
    str8_list_pushf(arena, &out, "%s{\"name\":\"$ReturnValue\",\"value\":\"%S\",\"type\":\"%S\",\"variablesReference\":0,\"evaluateName\":\"$ReturnValue\"}",
                    first ? "" : ",", dapd_json_escape(arena, ses.ret_val.value), dapd_json_escape(arena, ses.ret_val.type_name));
  }
  *json_out = str8_list_join(arena, &out, 0);
  dapd_inspect_end(&in);
  return 1;
}

internal B32
dapd_globals_json(Arena *arena, D_Entity *thread, U64 frame_idx, U64 start, U64 count, String8 *json_out, char **error_out)
{
  DAPD_Inspect in = {0};
  if(thread == &d_entity_nil) { *error_out = "no such thread"; return 0; }
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  if(!dapd_inspect_begin(arena, &in, thread, frame_idx, error_out)) { return 0; }
  RDI_Parsed *rdi = in.rdi;
  String8List out = {0};
  U64 limit = (count != 0) ? count : 64;
  U64 emitted = 0;
  U64 seen_idx = 0;
  if(rdi != 0 && rdi != &rdi_parsed_nil)
  {
    U64 gcount = 0;
    RDI_Symbol *globals = rdi_table_from_name(rdi, GlobalVariables, &gcount);
    U64 fid = dapd_frame_id(thread->id, frame_idx);
    for(U64 gi = 1; gi < gcount && emitted < limit; gi += 1)
    {
      if((gi & 63) == 0 && dapd_active_cancelled()) { break; }
      U64 nsz = 0;
      U8 *nstr = rdi_string_from_idx(rdi, globals[gi].name_string_idx, &nsz);
      String8 name = str8(nstr, nsz);
      if(name.size == 0 || name.str[0] == '_' || str8_find_needle(name, 0, s("`"), 0) < name.size) { continue; }
      if(seen_idx++ < start) { continue; }
      str8_list_push(arena, &out, dapd_var_item(arena, fid, name, name, -1, 0, str8_zero(), emitted == 0));
      emitted += 1;
    }
  }
  *json_out = str8_list_join(arena, &out, 0);
  dapd_inspect_end(&in);
  return 1;
}

internal String8
dapd_expand_obj_ids(Arena *arena, String8 expr)
{
  if(ses.obj_id_count == 0 || str8_find_needle(expr, 0, s("$"), 0) >= expr.size) { return expr; }
  String8List parts = {0};
  U64 pos = 0;
  for(U64 i = 0; i < expr.size; i += 1)
  {
    if(expr.str[i] != '$') { continue; }
    if(i > 0 && (char_is_alpha(expr.str[i-1]) || char_is_digit(expr.str[i-1], 10) || expr.str[i-1] == '_')) { continue; }
    U64 j = i + 1;
    while(j < expr.size && char_is_digit(expr.str[j], 10)) { j += 1; }
    if(j == i + 1) { continue; }
    if(j < expr.size && (char_is_alpha(expr.str[j]) || expr.str[j] == '_')) { continue; }
    U64 oid = u64_from_str8(str8(expr.str + i + 1, j - (i + 1)), 10);
    if(oid == 0 || oid > ses.obj_id_count) { continue; }
    str8_list_push(arena, &parts, str8(expr.str + pos, i - pos));
    str8_list_pushf(arena, &parts, "((%S)0x%I64x)", ses.obj_ids[oid - 1].type_name, ses.obj_ids[oid - 1].addr);
    pos = j;
    i = j - 1;
  }
  if(parts.node_count == 0) { return expr; }
  if(pos < expr.size) { str8_list_push(arena, &parts, str8_skip(expr, pos)); }
  return str8_list_join(arena, &parts, 0);
}

internal void
dapd_capture_pending_return(Arena *arena, D_Entity *thread)
{
  MemoryZeroStruct(&ses.pending_ret);
  D_Entity *process = d_entity_ancestor_from_kind(thread, D_EntityKind_Process);
  if(thread == &d_entity_nil || process == &d_entity_nil) { return; }
  Access *acc = access_open();
  U64 rip = d_cached_rip_from_thread(thread);
  D_Entity *mod = d_module_from_process_vaddr(process, rip);
  U64 voff = d_voff_from_vaddr(mod, rip);
  RDI_Parsed *rdi = di_rdi_from_key(acc, d_dbgi_key_from_module(mod), 1, 0);
  if(rdi != 0 && rdi != &rdi_parsed_nil)
  {
    U32 proc_idx = rdi_vmap_idx_from_section_kind_voff(rdi, RDI_SectionKind_GlobalVMap, voff);
    if(proc_idx == 0)
    {
      U32 scope_idx = rdi_vmap_idx_from_section_kind_voff(rdi, RDI_SectionKind_ScopeVMap, voff);
      RDI_Scope *sc = rdi_element_from_name_idx(rdi, Scopes, scope_idx);
      proc_idx = sc->proc_idx;
    }
    if(proc_idx != 0)
    {
      RDI_Symbol *proc = rdi_element_from_name_idx(rdi, Procedures, proc_idx);
      U64 pnsz = 0;
      U8 *pn = rdi_string_from_idx(rdi, proc->name_string_idx, &pnsz);
      RDI_TypeNode *fn_t = rdi_element_from_name_idx(rdi, TypeNodes, proc->type_idx);
      RDI_TypeNode *ret_t = (fn_t->kind == RDI_TypeKind_Function || fn_t->kind == RDI_TypeKind_Method)
                            ? rdi_element_from_name_idx(rdi, TypeNodes, fn_t->constructed.direct_type_idx) : 0;
      if(ret_t != 0 && ret_t->kind != RDI_TypeKind_Void && ret_t->kind != RDI_TypeKind_Null)
      {
        ses.pending_ret.pending = 1;
        ses.pending_ret.proc_name = push_str8_copy(ses.arena, str8(pn, pnsz));
        U64 tnsz = 0;
        U8 *tn = rdi_string_from_idx(rdi, ret_t->user_defined.name_string_idx, &tnsz);
        String8 tname = tnsz != 0 ? str8(tn, tnsz) : s("int64");
        if(ret_t->kind == RDI_TypeKind_S32)      { tname = s("int32");  ses.pending_ret.is_signed = 1; ses.pending_ret.byte_size = 4; }
        else if(ret_t->kind == RDI_TypeKind_U32) { tname = s("uint32"); ses.pending_ret.byte_size = 4; }
        else if(ret_t->kind == RDI_TypeKind_S64) { tname = s("int64");  ses.pending_ret.is_signed = 1; ses.pending_ret.byte_size = 8; }
        else if(ret_t->kind == RDI_TypeKind_U64) { tname = s("uint64"); ses.pending_ret.byte_size = 8; }
        else if(ret_t->kind == RDI_TypeKind_F32) { tname = s("float");  ses.pending_ret.is_float = 1; ses.pending_ret.byte_size = 4; }
        else if(ret_t->kind == RDI_TypeKind_F64) { tname = s("double"); ses.pending_ret.is_float = 1; ses.pending_ret.is_f64 = 1; ses.pending_ret.byte_size = 8; }
        else if(ret_t->kind == RDI_TypeKind_Ptr) { tname = s("void *"); ses.pending_ret.byte_size = 8; }
        else { ses.pending_ret.byte_size = ret_t->byte_size ? ret_t->byte_size : 8; }
        ses.pending_ret.type_name = push_str8_copy(ses.arena, tname);
      }
    }
  }
  access_close(acc);
}

internal void
dapd_finish_pending_return(Arena *arena, D_Entity *thread)
{
  if(!ses.pending_ret.pending || thread == &d_entity_nil) { return; }
  ARCH_Info *arch_info = arch_info_from_arch(thread->arch);
  void *block = d_cached_reg_block_from_thread(arena, thread->handle);
  if(block != 0 && arch_info != &arch_info_nil)
  {
    String8 reg_name = ses.pending_ret.is_float ? s("xmm0") : s("rax");
    ARCH_RegCode code = arch_reg_code_from_name(arch_info, reg_name);
    if(code != 0)
    {
      U8 raw[16] = {0};
      Rng1U16 rng = arch_info->reg_code_rng_table[code];
      U64 rsz = Min(sizeof(raw), (U64)(rng.max - rng.min));
      arch_reg_block_read_range(arch_info, block, r1u16(rng.min, (U16)(rng.min + rsz)), raw);
      U64 u64v = 0;
      MemoryCopy(&u64v, raw, Min(rsz, sizeof(u64v)));
      String8 val_str = {0};
      if(ses.pending_ret.is_float && ses.pending_ret.is_f64)
      {
        F64 f = 0; MemoryCopy(&f, raw, sizeof(f));
        val_str = push_str8f(arena, "%g", f);
      }
      else if(ses.pending_ret.is_float)
      {
        F32 f = 0; MemoryCopy(&f, raw, sizeof(f));
        val_str = push_str8f(arena, "%g", (F64)f);
      }
      else if(ses.pending_ret.is_signed && ses.pending_ret.byte_size == 4)
      {
        val_str = push_str8f(arena, "%d", (S32)u64v);
      }
      else if(ses.pending_ret.is_signed)
      {
        val_str = push_str8f(arena, "%I64d", (S64)u64v);
      }
      else if(str8_match(ses.pending_ret.type_name, s("void *"), 0))
      {
        val_str = push_str8f(arena, "0x%I64x", u64v);
      }
      else
      {
        val_str = push_str8f(arena, "%I64u", u64v);
      }
      ses.ret_val.valid = 1;
      ses.ret_val.proc_name = ses.pending_ret.proc_name;
      ses.ret_val.type_name = ses.pending_ret.type_name;
      ses.ret_val.value = push_str8_copy(ses.arena, val_str);
      ses.ret_val.raw_u64 = u64v;
    }
  }
  ses.pending_ret.pending = 0;
}

internal U64 dapd_parse_address(String8 text);

internal B32
dapd_set_reg(Arena *arena, D_Entity *thread, String8 reg_name, String8 val_str, String8 *value_out, String8 *type_out, char **error_out)
{
  if(thread == &d_entity_nil) { *error_out = "no such thread"; return 0; }
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  ARCH_Info *arch_info = arch_info_from_arch(thread->arch);
  ARCH_RegCode code = arch_reg_code_from_name(arch_info, reg_name);
  if(code == 0) { *error_out = "unknown register"; return 0; }
  void *block = d_cached_reg_block_from_thread(arena, thread->handle);
  if(block == 0) { *error_out = "registers unavailable"; return 0; }
  U64 v = dapd_parse_address(val_str);
  Rng1U16 rng = arch_info->reg_code_rng_table[code];
  U64 sz = rng.max - rng.min;
  if(sz == 0 || sz > 8) { *error_out = "unsupported register width"; return 0; }
  U8 bytes[8] = {0};
  MemoryCopy(bytes, &v, sz);
  if(!arch_reg_block_write_range(arch_info, block, rng, bytes) || !d_thread_write_reg_block(thread->handle, block))
  {
    *error_out = "failed to write register";
    return 0;
  }
  *value_out = (sz <= 4) ? push_str8f(arena, "0x%08x", (U32)v) : push_str8f(arena, "0x%016I64x", v);
  *type_out = s("register");
  return 1;
}

// x64 general purpose registers of one frame, in hex
internal B32
dapd_regs_json(Arena *arena, D_Entity *thread, U64 frame_idx, String8 *json_out, char **error_out)
{
  DAPD_Inspect in = {0};
  if(thread == &d_entity_nil) { *error_out = "no such thread"; return 0; }
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  if(!dapd_inspect_begin(arena, &in, thread, frame_idx, error_out)) { return 0; }
  char *names[] = {"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip","eflags"};
  String8List out = {0};
  for EachElement(idx, names)
  {
    E_Eval eval = e_eval_from_string(str8_cstring(names[idx]));
    if(dapd_eval_has_error(eval)) { continue; }
    U64 value = e_value_eval_from_eval(eval).value.u64;
    String8 text = idx == ArrayCount(names)-1 ? push_str8f(arena, "0x%08x", (U32)value) : push_str8f(arena, "0x%016I64x", value);
    str8_list_pushf(arena, &out, "%s{\"name\":\"%s\",\"value\":\"%S\",\"type\":\"register\",\"variablesReference\":0}", out.node_count ? "," : "", names[idx], text);
  }
  *json_out = str8_list_join(arena, &out, 0);
  dapd_inspect_end(&in);
  return 1;
}

internal void
dapd_cmd_locals(Arena *arena, D_Entity *thread, U64 frame_idx)
{
  String8 json = {0};
  char *error = 0;
  if(!dapd_locals_json(arena, thread, frame_idx, &json, &error)) { dapd_emit("{\"event\":\"error\",\"message\":\"%s\"}", error); return; }
  dapd_emit("{\"event\":\"locals\",\"thread\":%I64u,\"frame\":%I64u,\"variables\":[%S]}", thread->handle.entity_id, frame_idx, json);
}

global U64 dapd_eval_ref = 0;
global U64 dapd_eval_mem_addr = 0;
global B32 dapd_eval_has_mem = 0;
global U64 dapd_eval_loc_ref = 0;
global B32 dapd_eval_read_only = 1;
global String8 dapd_eval_edit_val = {0};
global U64 dapd_eval_indexed = 0;
global U64 dapd_eval_named = 0;

// Splits a trailing VS/RAD format specifier (`expr,x`, `ptr,100`, `p,s8`, `v,na`, `v,nv`).
internal void
dapd_split_fmt(String8 expr, String8 *base_out, String8 *fmt_out, U64 *slice_out, B32 *raw_out)
{
  *base_out = expr;
  *fmt_out = str8_zero();
  *slice_out = 0;
  *raw_out = 0;
  S64 depth = 0;
  U8 quote = 0;
  U64 comma = max_U64;
  for(U64 i = 0; i < expr.size; i += 1)
  {
    U8 ch = expr.str[i];
    if(quote != 0)
    {
      if(ch == '\\' && i + 1 < expr.size) { i += 1; continue; }
      if(ch == quote) { quote = 0; }
      continue;
    }
    if(ch == '"' || ch == '\'') { quote = ch; continue; }
    if(ch == '(' || ch == '[' || ch == '{') { depth += 1; continue; }
    if((ch == ')' || ch == ']' || ch == '}') && depth > 0) { depth -= 1; continue; }
    if(ch == ',' && depth == 0) { comma = i; }
  }
  if(comma == max_U64 || comma == 0) { return; }
  String8 spec = str8_skip_chop_whitespace(str8_skip(expr, comma + 1));
  if(spec.size == 0) { return; }
  B32 all_digits = 1;
  for(U64 i = 0; i < spec.size; i += 1)
  {
    if(!char_is_digit(spec.str[i], 10)) { all_digits = 0; break; }
  }
  if(all_digits)
  {
    U64 n = u64_from_str8(spec, 10);
    if(n == 0) { return; }
    *base_out = str8_skip_chop_whitespace(str8_prefix(expr, comma));
    *slice_out = n;
    return;
  }
  char *known[] = {"x", "X", "h", "d", "i", "u", "o", "b", "c", "hr",
                   "s", "sb", "s8", "s8b", "su", "sub", "s32", "s32b", "na", "nv", "!"};
  B32 valid = 0;
  for EachElement(k, known)
  {
    if(str8_match(spec, str8_cstring(known[k]), 0)) { valid = 1; break; }
  }
  if(!valid && nv_extract_view(spec).size != 0) { valid = 1; }
  if(!valid) { return; }
  *base_out = str8_skip_chop_whitespace(str8_prefix(expr, comma));
  *fmt_out = spec;
  *raw_out = str8_match(spec, s("nv"), 0) || str8_match(spec, s("!"), 0);
}

internal B32
dapd_eval_ex(Arena *arena, D_Entity *thread, U64 frame_idx, String8 expr, String8 context, B32 hex_fmt, String8 *value_out, String8 *type_out, char **error_out)
{
  dapd_eval_ref = 0;
  dapd_eval_mem_addr = 0;
  dapd_eval_has_mem = 0;
  dapd_eval_loc_ref = 0;
  dapd_eval_read_only = 1;
  dapd_eval_edit_val = str8_zero();
  dapd_eval_indexed = 0;
  dapd_eval_named = 0;
  DAPD_Inspect in = {0};
  if(thread == &d_entity_nil) { *error_out = "no such thread"; return 0; }
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  String8 base_expr = {0};
  String8 fmt = {0};
  U64 slice_count = 0;
  B32 raw = 0;
  dapd_split_fmt(expr, &base_expr, &fmt, &slice_count, &raw);
  if(hex_fmt && fmt.size == 0) { fmt = s("x"); }
  if(base_expr.size == 0) { *error_out = "empty expression"; return 0; }
  if(str8_match(base_expr, s("$ReturnValue"), StringMatchFlag_CaseInsensitive))
  {
    if(!ses.ret_val.valid) { *error_out = "no return value captured"; return 0; }
    *type_out = ses.ret_val.type_name;
    *value_out = (str8_match(fmt, s("x"), 0) || str8_match(fmt, s("h"), 0)) ? push_str8f(arena, "0x%I64x", ses.ret_val.raw_u64) : ses.ret_val.value;
    return 1;
  }
  base_expr = dapd_expand_obj_ids(arena, base_expr);
  if(!dapd_inspect_begin(arena, &in, thread, frame_idx, error_out)) { return 0; }
  E_Eval eval = e_eval_from_string(base_expr);
  B32 ok = 1;
  if(eval.msgs.max_kind != E_MsgKind_Null || eval.irtree.msgs.max_kind != E_MsgKind_Null)
  {
    E_MsgList *msgs = eval.msgs.max_kind != E_MsgKind_Null ? &eval.msgs : &eval.irtree.msgs;
    String8 text = msgs->first != 0 ? msgs->first->text : s("evaluation failed");
    char *msg = push_array(arena, char, text.size + 1);
    MemoryCopy(msg, text.str, text.size);
    *error_out = msg;
    ok = 0;
  }
  else
  {
    E_TypeKey base_key = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
    E_TypeKind base_kind = e_type_kind_from_key(base_key);
    *type_out = e_type_string_from_key(arena, eval.irtree.type_key);
    dapd_eval_has_mem = dapd_eval_memory_ref(eval, &dapd_eval_mem_addr);
    dapd_eval_loc_ref = dapd_eval_value_loc_ref(eval);
    dapd_eval_edit_val = dapd_eval_edit_value(arena, eval, &dapd_eval_read_only);
    if(slice_count != 0 && (base_kind == E_TypeKind_Ptr || base_kind == E_TypeKind_Array))
    {
      *value_out = push_str8f(arena, "[%I64u elements]", slice_count);
      dapd_eval_indexed = slice_count;
      dapd_eval_named = 0;
      U64 idx = dapd_entry_new(dapd_frame_id(thread->id, frame_idx), -1, base_expr, raw);
      if(idx != max_U64)
      {
        ses.var_table[idx].slice_count = slice_count;
        dapd_eval_ref = DAPD_VAR_REF_BASE + idx;
      }
    }
    else
    {
      B32 is_hover = str8_match(context, s("hover"), 0);
      String8 eff_fmt = (is_hover && fmt.size == 0 && !raw) ? s("na") : fmt;
      String8 val = dapd_display_value(arena, eval, raw, eff_fmt);
      if(is_hover && base_kind == E_TypeKind_Ptr && val.size == 0)
      {
        U64 ptr = e_value_eval_from_eval(eval).value.u64;
        val = (ptr == 0) ? s("NULL") : push_str8f(arena, "0x%I64x", ptr);
      }
      if(is_hover && val.size > 512)
      {
        val = push_str8f(arena, "%S...", str8_prefix(val, 512));
      }
      *value_out = val;
      dapd_eval_child_counts(arena, eval, raw, &dapd_eval_indexed, &dapd_eval_named);
      if(dapd_type_is_expandable(eval.irtree.type_key) || (!raw && dapd_natvis_expandable(arena, eval)))
      {
        U64 idx = dapd_entry_new(dapd_frame_id(thread->id, frame_idx), -1, base_expr, raw);
        if(idx != max_U64) { dapd_eval_ref = DAPD_VAR_REF_BASE + idx; }
      }
    }
  }
  dapd_inspect_end(&in);
  return ok;
}

internal B32
dapd_eval(Arena *arena, D_Entity *thread, U64 frame_idx, String8 expr, String8 *value_out, String8 *type_out, char **error_out)
{
  return dapd_eval_ex(arena, thread, frame_idx, expr, str8_zero(), 0, value_out, type_out, error_out);
}

// numeric value of an evaluated expression, as either an integer or a float
internal void
dapd_numeric_from_eval(E_Eval eval, S64 *i_out, F64 *f_out, B32 *is_float_out)
{
  E_Eval v = e_value_eval_from_eval(eval);
  E_TypeKey key = e_type_key_unwrap(eval.irtree.type_key, E_TypeUnwrapFlag_All);
  E_TypeKind kind = e_type_kind_from_key(key);
  U64 size = e_type_byte_size_from_key(key);
  *is_float_out = (kind == E_TypeKind_F32 || kind == E_TypeKind_F64);
  if(kind == E_TypeKind_F32) { *f_out = v.value.f32; *i_out = (S64)v.value.f32; }
  else if(kind == E_TypeKind_F64) { *f_out = v.value.f64; *i_out = (S64)v.value.f64; }
  else
  {
    B32 sign = e_type_kind_is_signed(kind);
    S64 i = (S64)v.value.u64;
    if(size == 1) { i = sign ? (S64)v.value.s8 : (S64)v.value.u8; }
    else if(size == 2) { i = sign ? (S64)v.value.s16 : (S64)v.value.u16; }
    else if(size == 4) { i = sign ? (S64)v.value.s32 : (S64)v.value.u32; }
    *i_out = i;
    *f_out = sign ? (F64)i : (F64)(U64)i;
  }
}

// assigns a scalar to the memory behind an lvalue expression
internal B32
dapd_set_value(Arena *arena, D_Entity *thread, U64 frame_idx, String8 target, String8 value_expr, String8 *value_out, String8 *type_out, char **error_out)
{
  DAPD_Inspect in = {0};
  if(thread == &d_entity_nil) { *error_out = "no such thread"; return 0; }
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  if(!dapd_inspect_begin(arena, &in, thread, frame_idx, error_out)) { return 0; }
  B32 ok = 0;
  E_Eval dst = e_eval_from_string(target);
  E_Eval src = e_eval_from_string(value_expr);
  E_TypeKey dst_key = e_type_key_unwrap(dst.irtree.type_key, DAPD_UNWRAP_FLAGS);
  E_TypeKind dst_kind = e_type_kind_from_key(dst_key);
  U64 size = e_type_byte_size_from_key(dst_key);
  D_Entity *space_entity = rd_ctrl_entity_from_eval_space(dst.space);
  if(dapd_eval_has_error(dst)) { *error_out = "cannot evaluate the variable"; }
  else if(dapd_eval_has_error(src)) { *error_out = "cannot evaluate the new value"; }
  else if(dst.irtree.mode != E_Mode_Offset || space_entity->kind != D_EntityKind_Process) { *error_out = "variable is not backed by memory"; }
  else if(!(e_type_kind_is_basic_or_enum(dst_kind) || e_type_kind_is_pointer_or_ref(dst_kind)) || size == 0 || size > 8) { *error_out = "only scalar variables can be set"; }
  else
  {
    S64 si = 0; F64 sf = 0; B32 src_float = 0;
    dapd_numeric_from_eval(src, &si, &sf, &src_float);
    U8 bytes[8] = {0};
    if(dst_kind == E_TypeKind_F32) { F32 f = (F32)(src_float ? sf : (F64)si); MemoryCopy(bytes, &f, 4); }
    else if(dst_kind == E_TypeKind_F64) { F64 f = src_float ? sf : (F64)si; MemoryCopy(bytes, &f, 8); }
    else
    {
      S64 i = src_float ? (S64)sf : si;
      if(dst_kind == E_TypeKind_Bool) { i = i != 0; }
      MemoryCopy(bytes, &i, size);
    }
    if(d_process_write(space_entity->handle, r1u64(dst.value.u64, dst.value.u64 + size), bytes))
    {
      if(dapd.dap_mode)
      {
        dapd_dap_event(arena, "memory", push_str8f(arena, "\"memoryReference\":\"0x%I64x\",\"offset\":0,\"count\":%I64u", dst.value.u64, size));
      }
      // the evaluation cache still holds the old value, so read back through a fresh session
      dapd_inspect_end(&in);
      return dapd_eval(arena, thread, frame_idx, target, value_out, type_out, error_out);
    }
    else
    {
      *error_out = "failed to write debuggee memory";
    }
  }
  dapd_inspect_end(&in);
  return ok;
}

internal void
dapd_cmd_eval(Arena *arena, D_Entity *thread, U64 frame_idx, String8 expr)
{
  String8 value = {0};
  String8 type = {0};
  char *error = 0;
  if(!dapd_eval(arena, thread, frame_idx, expr, &value, &type, &error))
  {
    dapd_emit("{\"event\":\"error\",\"message\":\"%S\"}", dapd_json_escape(arena, str8_cstring(error)));
    return;
  }
  dapd_emit("{\"event\":\"eval\",\"expr\":\"%S\",\"value\":\"%S\",\"type\":\"%S\"}",
            dapd_json_escape(arena, expr), dapd_json_escape(arena, value), dapd_json_escape(arena, type));
}

////////////////////////////////
//~ Breakpoints

internal String8
dapd_normalize_path(Arena *arena, String8 path)
{
  String8 result = push_str8_copy(arena, path);
  for(U64 idx = 0; idx < result.size; idx += 1)
  {
    if(result.str[idx] == '\\')
    {
      result.str[idx] = '/';
    }
  }
  return result;
}

internal void dapd_dap_event(Arena *arena, char *name, String8 body);

internal String8
dapd_module_json(Arena *arena, D_Entity *m, B32 has_syms)
{
  String8 path = dapd_normalize_path(arena, m->string);
  String8 name = str8_skip_last_slash(path);
  D_Entity *dbg_path = d_entity_child_from_kind(m, D_EntityKind_DebugInfoPath);
  String8 sym_file = {0};
  if(dbg_path != &d_entity_nil && dbg_path->string.size != 0)
  {
    sym_file = push_str8f(arena, ",\"symbolFilePath\":\"%S\"",
                          dapd_json_escape(arena, dapd_normalize_path(arena, dbg_path->string)));
  }
  return push_str8f(arena,
                    "\"id\":%I64u,\"name\":\"%S\",\"path\":\"%S\",\"addressRange\":\"0x%I64x-0x%I64x\",\"symbolStatus\":\"%s\"%S",
                    m->handle.entity_id, dapd_json_escape(arena, name), dapd_json_escape(arena, path),
                    m->vaddr_range.min, m->vaddr_range.max,
                    has_syms ? "Symbols loaded." : "No symbols.", sym_file);
}

internal String8 dapd_base64_encode(Arena *arena, String8 data);

internal U64
dapd_viz_eval_addr(E_Eval eval, E_TypeKey *pointee_tk_out)
{
  E_TypeKey tk = e_type_key_unwrap(eval.irtree.type_key, E_TypeUnwrapFlag_AllDecorative);
  E_TypeKind kind = e_type_kind_from_key(tk);
  if(kind == E_TypeKind_Ptr || kind == E_TypeKind_LRef || kind == E_TypeKind_RRef)
  {
    E_Eval deref = e_value_eval_from_eval(eval);
    if(pointee_tk_out) { *pointee_tk_out = e_type_key_unwrap(e_type_key_direct(tk), E_TypeUnwrapFlag_AllDecorative); }
    return deref.value.u64;
  }
  if(pointee_tk_out) { *pointee_tk_out = tk; }
  return (eval.irtree.mode == E_Mode_Offset) ? eval.value.u64 : 0;
}

internal String8
dapd_viz_dtype_from_tk(E_TypeKey tk, U64 *elem_bytes_out)
{
  E_TypeKind k = e_type_kind_from_key(e_type_key_unwrap(tk, E_TypeUnwrapFlag_AllDecorative));
  if(k == E_TypeKind_F64) { *elem_bytes_out = 8; return s("f64"); }
  if(k == E_TypeKind_F32) { *elem_bytes_out = 4; return s("f32"); }
  if(k == E_TypeKind_S32) { *elem_bytes_out = 4; return s("i32"); }
  if(k == E_TypeKind_U32) { *elem_bytes_out = 4; return s("u32"); }
  if(k == E_TypeKind_S16) { *elem_bytes_out = 2; return s("i16"); }
  if(k == E_TypeKind_U16) { *elem_bytes_out = 2; return s("u16"); }
  if(k == E_TypeKind_S8 || k == E_TypeKind_Char8) { *elem_bytes_out = 1; return s("i8"); }
  if(k == E_TypeKind_U8 || k == E_TypeKind_UChar8) { *elem_bytes_out = 1; return s("u8"); }
  *elem_bytes_out = 4;
  return s("f32");
}

internal U64
dapd_viz_dtype_bytes(String8 dtype)
{
  if(str8_match(dtype, s("f64"), 0)) { return 8; }
  if(str8_match(dtype, s("f32"), 0) || str8_match(dtype, s("i32"), 0) || str8_match(dtype, s("u32"), 0)) { return 4; }
  if(str8_match(dtype, s("i16"), 0) || str8_match(dtype, s("u16"), 0)) { return 2; }
  if(str8_match(dtype, s("i8"), 0)  || str8_match(dtype, s("u8"), 0))  { return 1; }
  return 4;
}

internal F64
dapd_viz_read_f64(U8 *p, String8 dtype)
{
  if(str8_match(dtype, s("f64"), 0)) { F64 v = 0; MemoryCopy(&v, p, 8); return v; }
  if(str8_match(dtype, s("f32"), 0)) { F32 v = 0; MemoryCopy(&v, p, 4); return (F64)v; }
  if(str8_match(dtype, s("i32"), 0)) { S32 v = 0; MemoryCopy(&v, p, 4); return (F64)v; }
  if(str8_match(dtype, s("u32"), 0)) { U32 v = 0; MemoryCopy(&v, p, 4); return (F64)v; }
  if(str8_match(dtype, s("i16"), 0)) { S16 v = 0; MemoryCopy(&v, p, 2); return (F64)v; }
  if(str8_match(dtype, s("u16"), 0)) { U16 v = 0; MemoryCopy(&v, p, 2); return (F64)v; }
  if(str8_match(dtype, s("i8"), 0))  { S8  v = 0; MemoryCopy(&v, p, 1); return (F64)v; }
  if(str8_match(dtype, s("u8"), 0))  { U8  v = 0; MemoryCopy(&v, p, 1); return (F64)v; }
  F32 v = 0; MemoryCopy(&v, p, 4); return (F64)v;
}

internal U64
dapd_viz_image_bpp(String8 fmt)
{
  if(str8_match(fmt, s("RGBA32F"), StringMatchFlag_CaseInsensitive)) { return 16; }
  if(str8_match(fmt, s("RGB8"), StringMatchFlag_CaseInsensitive))    { return 3; }
  if(str8_match(fmt, s("R8"), StringMatchFlag_CaseInsensitive))      { return 1; }
  if(str8_match(fmt, s("R16F"), StringMatchFlag_CaseInsensitive))    { return 2; }
  return 4; // RGBA8, BGRA8, R32F
}

internal B32
dapd_list_viewers_json(Arena *arena, D_Entity *thread, U64 frame_idx, String8 expr, String8 *json_out, char **error_out)
{
  DAPD_Inspect in = {0};
  if(!dapd_inspect_begin(arena, &in, thread, frame_idx, error_out)) { return 0; }
  E_Eval eval = e_eval_from_string(expr);
  if(eval.msgs.max_kind >= E_MsgKind_ResolutionFailure)
  {
    *error_out = "failed to evaluate expression";
    dapd_inspect_end(&in);
    return 0;
  }
  E_TypeKey base_tk = e_type_key_unwrap(eval.irtree.type_key, E_TypeUnwrapFlag_AllDecorative);
  E_TypeKey elem_tk = base_tk;
  U64 addr = dapd_viz_eval_addr(eval, &elem_tk);
  E_TypeKind base_kind = e_type_kind_from_key(base_tk);
  if(base_kind == E_TypeKind_Array)
  {
    elem_tk = e_type_key_unwrap(e_type_key_direct(base_tk), E_TypeUnwrapFlag_AllDecorative);
  }
  E_TypeKind ek = e_type_kind_from_key(elem_tk);
  B32 has_string = (base_kind == E_TypeKind_Ptr || base_kind == E_TypeKind_Array) &&
                   (ek == E_TypeKind_Char8 || ek == E_TypeKind_UChar8 || ek == E_TypeKind_S8 || ek == E_TypeKind_U8 ||
                    ek == E_TypeKind_Char16 || ek == E_TypeKind_UChar16 || ek == E_TypeKind_U16);
  B32 has_numeric_buf = (base_kind == E_TypeKind_Ptr || base_kind == E_TypeKind_Array) &&
                        (ek == E_TypeKind_F32 || ek == E_TypeKind_F64 || ek == E_TypeKind_S32 || ek == E_TypeKind_U32 ||
                         ek == E_TypeKind_S16 || ek == E_TypeKind_U16 || ek == E_TypeKind_U8 || ek == E_TypeKind_S8);
  B32 has_struct = (base_kind == E_TypeKind_Struct || base_kind == E_TypeKind_Class || base_kind == E_TypeKind_Union);
  NvMatch nvm = {0};
  B32 has_ui_vis = nv_find_type(arena, base_tk, &nvm, 0) && nv_has_ui_visualizer(&nvm, str8_zero());
  String8List vs = {0};
  if(has_ui_vis || has_numeric_buf) { str8_list_push(arena, &vs, s("\"image\"")); }
  if(has_numeric_buf || has_struct) { str8_list_push(arena, &vs, s("\"matrix\"")); }
  if(has_numeric_buf)               { str8_list_push(arena, &vs, s("\"plot\"")); }
  if(has_string)                    { str8_list_push(arena, &vs, s("\"string\"")); }
  if(has_struct || base_kind == E_TypeKind_U32 || has_numeric_buf) { str8_list_push(arena, &vs, s("\"color\"")); }
  if(addr != 0)                     { str8_list_push(arena, &vs, s("\"memory\"")); }
  str8_list_push(arena, &vs, s("\"raw\""));
  String8List joined = {0};
  for(String8Node *n = vs.first; n != 0; n = n->next)
  {
    str8_list_pushf(arena, &joined, "%s%S", joined.node_count ? "," : "", n->string);
  }
  *json_out = push_str8f(arena, "\"viewers\":[%S]", str8_list_join(arena, &joined, 0));
  dapd_inspect_end(&in);
  return 1;
}

internal B32
dapd_visualize_json(Arena *arena, D_Entity *thread, U64 frame_idx, String8 expr, String8 viewer, DJ_Node *params, String8 *json_out, char **error_out)
{
  DAPD_Inspect in = {0};
  if(!dapd_inspect_begin(arena, &in, thread, frame_idx, error_out)) { return 0; }
  E_Eval eval = e_eval_from_string(expr);
  if(eval.msgs.max_kind >= E_MsgKind_ResolutionFailure)
  {
    *error_out = "failed to evaluate expression";
    dapd_inspect_end(&in);
    return 0;
  }
  E_TypeKey base_tk = e_type_key_unwrap(eval.irtree.type_key, E_TypeUnwrapFlag_AllDecorative);
  E_TypeKey pointee_tk = base_tk;
  U64 addr = dapd_viz_eval_addr(eval, &pointee_tk);
  U64 max_bytes = dj_u64(params, "maxBytes", 2 * 1024 * 1024);
  max_bytes = Clamp(1, max_bytes, 16 * 1024 * 1024);
  D_Entity *process = in.process;

  if(str8_match(viewer, s("image"), 0))
  {
    U64 width  = Max(dj_u64(params, "width", 1), 1);
    U64 height = Max(dj_u64(params, "height", 1), 1);
    String8 fmt = dj_str(params, "format");
    if(fmt.size == 0) { fmt = s("RGBA8"); }
    U64 bpp = dapd_viz_image_bpp(fmt);
    U64 stride = dj_u64(params, "stride", width * bpp);
    U64 total = Min(stride * height, max_bytes);
    if(addr == 0) { *error_out = "expression has no memory address"; dapd_inspect_end(&in); return 0; }
    D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(addr, addr + total), 1, now_time_us() + 2000000);
    String8 b64 = dapd_base64_encode(arena, slice.data);
    *json_out = push_str8f(arena,
                           "\"kind\":\"image\",\"width\":%I64u,\"height\":%I64u,\"stride\":%I64u,\"format\":\"%S\",\"encoding\":\"base64\",\"data\":\"%S\"",
                           width, height, stride, dapd_json_escape(arena, fmt), b64);
  }
  else if(str8_match(viewer, s("matrix"), 0))
  {
    E_TypeKey elem_tk = (e_type_kind_from_key(base_tk) == E_TypeKind_Array) ? e_type_key_direct(base_tk) : pointee_tk;
    U64 inferred_bytes = 4;
    String8 dtype = dj_str(params, "dtype");
    if(dtype.size == 0) { dtype = dapd_viz_dtype_from_tk(elem_tk, &inferred_bytes); }
    U64 elem_bytes = dapd_viz_dtype_bytes(dtype);
    U64 rows = Max(dj_u64(params, "rows", 1), 1);
    U64 cols = dj_u64(params, "cols", 0);
    if(cols == 0)
    {
      U64 byte_sz = e_type_byte_size_from_key(base_tk);
      cols = Max(byte_sz / Max(rows * elem_bytes, 1), 1);
    }
    String8 layout = dj_str(params, "layout");
    if(layout.size == 0) { layout = s("rowMajor"); }
    U64 count = Min(rows * cols, max_bytes / Max(elem_bytes, 1));
    if(addr == 0) { *error_out = "expression has no memory address"; dapd_inspect_end(&in); return 0; }
    D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(addr, addr + count * elem_bytes), 1, now_time_us() + 2000000);
    U64 avail = slice.data.size / elem_bytes;
    String8List vals = {0};
    for(U64 i = 0; i < avail; i += 1)
    {
      F64 v = dapd_viz_read_f64(slice.data.str + i * elem_bytes, dtype);
      str8_list_pushf(arena, &vals, "%s%.9g", i ? "," : "", v);
    }
    *json_out = push_str8f(arena,
                           "\"kind\":\"matrix\",\"rows\":%I64u,\"cols\":%I64u,\"dtype\":\"%S\",\"layout\":\"%S\",\"values\":[%S]",
                           rows, cols, dapd_json_escape(arena, dtype), dapd_json_escape(arena, layout), str8_list_join(arena, &vals, 0));
  }
  else if(str8_match(viewer, s("plot"), 0))
  {
    E_TypeKey elem_tk = (e_type_kind_from_key(base_tk) == E_TypeKind_Array) ? e_type_key_direct(base_tk) : pointee_tk;
    U64 inferred_bytes = 4;
    String8 dtype = dj_str(params, "dtype");
    if(dtype.size == 0) { dtype = dapd_viz_dtype_from_tk(elem_tk, &inferred_bytes); }
    U64 elem_bytes = dapd_viz_dtype_bytes(dtype);
    U64 count = dj_u64(params, "count", 0);
    if(count == 0)
    {
      E_Type *bt = e_type_from_key(base_tk);
      count = (bt->kind == E_TypeKind_Array && bt->count > 0) ? bt->count : 1;
    }
    count = Min(count, max_bytes / Max(elem_bytes, 1));
    if(addr == 0) { *error_out = "expression has no memory address"; dapd_inspect_end(&in); return 0; }
    D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(addr, addr + count * elem_bytes), 1, now_time_us() + 2000000);
    U64 avail = slice.data.size / elem_bytes;
    F64 vmin = 0.0, vmax = 0.0;
    String8List vals = {0};
    for(U64 i = 0; i < avail; i += 1)
    {
      F64 v = dapd_viz_read_f64(slice.data.str + i * elem_bytes, dtype);
      if(i == 0 || v < vmin) { vmin = v; }
      if(i == 0 || v > vmax) { vmax = v; }
      str8_list_pushf(arena, &vals, "%s%.9g", i ? "," : "", v);
    }
    *json_out = push_str8f(arena,
                           "\"kind\":\"plot\",\"count\":%I64u,\"dtype\":\"%S\",\"min\":%.9g,\"max\":%.9g,\"values\":[%S]",
                           avail, dapd_json_escape(arena, dtype), vmin, vmax, str8_list_join(arena, &vals, 0));
  }
  else if(str8_match(viewer, s("string"), 0))
  {
    E_TypeKey elem_tk = (e_type_kind_from_key(base_tk) == E_TypeKind_Array) ? e_type_key_direct(base_tk) : pointee_tk;
    E_TypeKind ek = e_type_kind_from_key(e_type_key_unwrap(elem_tk, E_TypeUnwrapFlag_AllDecorative));
    String8 enc = dj_str(params, "encoding");
    if(enc.size == 0)
    {
      enc = (ek == E_TypeKind_Char16 || ek == E_TypeKind_UChar16 || ek == E_TypeKind_U16) ? s("utf16") : s("utf8");
    }
    B32 is_utf16 = str8_match(enc, s("utf16"), StringMatchFlag_CaseInsensitive);
    U64 read_cap = Min(dj_u64(params, "length", 0) ? dj_u64(params, "length", 0) * (is_utf16 ? 2 : 1) : Min(max_bytes, 65536), max_bytes);
    if(addr == 0) { *error_out = "expression has no memory address"; dapd_inspect_end(&in); return 0; }
    D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(addr, addr + read_cap), 1, now_time_us() + 2000000);
    String8 text = {0};
    B32 truncated = 0;
    if(is_utf16)
    {
      U64 units = slice.data.size / 2;
      U16 *u16 = (U16 *)slice.data.str;
      U64 len = 0;
      while(len < units && u16[len] != 0) { len += 1; }
      truncated = (len == units && dj_u64(params, "length", 0) == 0);
      text = str8_from_16(arena, str16(u16, len));
    }
    else
    {
      U64 len = 0;
      while(len < slice.data.size && slice.data.str[len] != 0) { len += 1; }
      truncated = (len == slice.data.size && dj_u64(params, "length", 0) == 0);
      text = str8(slice.data.str, len);
    }
    String8 trimmed = str8_skip_chop_whitespace(text);
    char *mime = "text/plain";
    if(trimmed.size != 0 && (trimmed.str[0] == '{' || trimmed.str[0] == '[')) { mime = "application/json"; }
    else if(trimmed.size != 0 && trimmed.str[0] == '<') { mime = "application/xml"; }
    *json_out = push_str8f(arena,
                           "\"kind\":\"string\",\"encoding\":\"%S\",\"length\":%I64u,\"truncated\":%s,\"text\":\"%S\",\"mimeHint\":\"%s\"",
                           dapd_json_escape(arena, enc), text.size, truncated ? "true" : "false",
                           dapd_json_escape(arena, text), mime);
  }
  else if(str8_match(viewer, s("color"), 0))
  {
    F64 r = 0, g = 0, b = 0, a = 1.0;
    U64 byte_sz = e_type_byte_size_from_key(base_tk);
    if(addr != 0 && byte_sz >= 12)
    {
      U64 n = (byte_sz >= 16) ? 16 : 12;
      D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(addr, addr + n), 1, now_time_us() + 2000000);
      if(slice.data.size >= 12)
      {
        F32 f[4] = {0, 0, 0, 1.0f};
        MemoryCopy(f, slice.data.str, Min(slice.data.size, 16));
        r = Clamp(0.0, (F64)f[0], 1.0);
        g = Clamp(0.0, (F64)f[1], 1.0);
        b = Clamp(0.0, (F64)f[2], 1.0);
        a = Clamp(0.0, (F64)f[3], 1.0);
      }
    }
    else
    {
      E_Eval val = e_value_eval_from_eval(eval);
      U32 rgba = (U32)val.value.u64;
      r = ((rgba >> 0) & 0xff) / 255.0;
      g = ((rgba >> 8) & 0xff) / 255.0;
      b = ((rgba >> 16) & 0xff) / 255.0;
      a = ((rgba >> 24) & 0xff) / 255.0;
    }
    U32 ri = (U32)(r * 255.0 + 0.5);
    U32 gi = (U32)(g * 255.0 + 0.5);
    U32 bi = (U32)(b * 255.0 + 0.5);
    U32 ai = (U32)(a * 255.0 + 0.5);
    *json_out = push_str8f(arena,
                           "\"kind\":\"color\",\"r\":%.4f,\"g\":%.4f,\"b\":%.4f,\"a\":%.4f,\"hex\":\"#%02x%02x%02x%02x\"",
                           r, g, b, a, ri, gi, bi, ai);
  }
  else if(str8_match(viewer, s("memory"), 0))
  {
    U64 default_sz = e_type_byte_size_from_key(base_tk);
    if(default_sz == 0) { default_sz = 256; }
    U64 size = Min(dj_u64(params, "size", default_sz), max_bytes);
    if(addr == 0) { *error_out = "expression has no memory address"; dapd_inspect_end(&in); return 0; }
    D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(addr, addr + size), 1, now_time_us() + 2000000);
    String8 b64 = dapd_base64_encode(arena, slice.data);
    String8List anns = {0};
    E_TypeKind bk = e_type_kind_from_key(base_tk);
    if(bk == E_TypeKind_Struct || bk == E_TypeKind_Class || bk == E_TypeKind_Union)
    {
      E_MemberArray members = e_type_data_members_from_key(arena, base_tk);
      for EachIndex(mi, members.count)
      {
        E_Member *m = &members.v[mi];
        if(m->name.size == 0) { continue; }
        String8 tname = e_type_string_from_key(arena, m->type_key);
        U64 msz = e_type_byte_size_from_key(m->type_key);
        str8_list_pushf(arena, &anns, "%s{\"offset\":%I64u,\"size\":%I64u,\"label\":\"%S\",\"type\":\"%S\"}",
                        anns.node_count ? "," : "", m->off, msz,
                        dapd_json_escape(arena, m->name), dapd_json_escape(arena, tname));
      }
    }
    *json_out = push_str8f(arena,
                           "\"kind\":\"memory\",\"address\":\"0x%I64x\",\"size\":%I64u,\"data\":\"%S\",\"annotations\":[%S]",
                           addr, slice.data.size, b64, str8_list_join(arena, &anns, 0));
  }
  else
  {
    *error_out = "unsupported viewer kind";
    dapd_inspect_end(&in);
    return 0;
  }
  dapd_inspect_end(&in);
  return 1;
}

internal void
dapd_emit_natvis_diags(Arena *arena, String8 file_id, DX_DiagList *diags, String8List *json_out)
{
  for(DX_Diag *d = diags->first; d != 0; d = d->next)
  {
    String8 body = push_str8f(arena,
                              "\"file\":\"%S\",\"line\":%u,\"column\":%u,\"severity\":\"%S\",\"message\":\"%S\"",
                              dapd_json_escape(arena, file_id), d->line, d->col,
                              dapd_json_escape(arena, d->severity), dapd_json_escape(arena, d->message));
    if(dapd.dap_mode)
    {
      dapd_dap_event(arena, "raddbg/visualizerDiagnostic", body);
    }
    if(json_out != 0)
    {
      str8_list_pushf(arena, json_out, "%s{%S}", json_out->node_count ? "," : "", body);
    }
  }
}

internal void
dapd_load_natvis_path(Arena *arena, String8 raw_path, S32 prio_ov, B32 has_prio_ov,
                      String8List *loaded_json, String8List *diags_json)
{
  String8 path = dapd_normalize_path(arena, raw_path);
  String8 data = data_from_file_path(arena, path);
  DX_DiagList diags = {0};
  if(data.size == 0)
  {
    DX_Diag *d = push_array(arena, DX_Diag, 1);
    d->line = 1;
    d->col = 1;
    d->severity = str8_lit("error");
    d->message = str8_lit("Failed to read Natvis file");
    diags.first = diags.last = d;
    diags.count = 1;
    dapd_emit_natvis_diags(arena, path, &diags, diags_json);
    return;
  }
  NvSource *src = 0;
  nv_load_source(arena, path, str8_lit("file"), data, prio_ov, has_prio_ov, &diags, &src);
  dapd_emit_natvis_diags(arena, path, &diags, diags_json);
  if(src != 0 && loaded_json != 0)
  {
    str8_list_pushf(arena, loaded_json,
                    "%s{\"id\":\"%S\",\"source\":\"%S\",\"typeCount\":%I64u,\"hash\":\"%I64x\",\"diagnosticCount\":%I64u}",
                    loaded_json->node_count ? "," : "",
                    dapd_json_escape(arena, src->id), dapd_json_escape(arena, src->kind),
                    src->type_count, src->hash, src->diag_count);
  }
}

internal void
dapd_poll_natvis_hot_reload(Arena *arena)
{
  if(!ses.natvis_hot_reload) { return; }
  U64 now_us = dapd_now_us();
  if(now_us - ses.natvis_hot_reload_last_us < 250000) { return; }
  ses.natvis_hot_reload_last_us = now_us;
  for(U64 i = 0; i < nv_source_count; i += 1)
  {
    NvSource *src = &nv_sources[i];
    if(src->removed || !str8_match(src->kind, str8_lit("file"), 0)) { continue; }
    FileProperties props = properties_from_file_path(src->id);
    if(props.modified == 0 || props.modified == src->last_mtime) { continue; }
    String8 data = data_from_file_path(arena, src->id);
    if(data.size == 0) { continue; }
    if(u64_hash_from_str8(data) != src->hash)
    {
      DX_DiagList diags = {0};
      nv_load_source(arena, src->id, str8_lit("file"), data,
                     src->priority_override, src->has_priority_override, &diags, 0);
      dapd_emit_natvis_diags(arena, src->id, &diags, 0);
    }
    else
    {
      src->last_mtime = props.modified;
    }
  }
}

internal void
dapd_load_natvis_dir(Arena *arena, String8 dir)
{
  String8 pattern = push_str8f(arena, "%S/*.natvis", dir);
  WIN32_FIND_DATAA fd = {0};
  char *cpattern = push_array(arena, char, pattern.size + 1);
  MemoryCopy(cpattern, pattern.str, pattern.size);
  HANDLE h = FindFirstFileA(cpattern, &fd);
  if(h == INVALID_HANDLE_VALUE) { return; }
  do
  {
    nv_load_file(push_str8f(arena, "%S/%s", dir, fd.cFileName));
  } while(FindNextFileA(h, &fd));
  FindClose(h);
}

global U64 dapd_scanned_pdbs[256];
global U64 dapd_scanned_pdb_count = 0;

// loads natvis embedded in the PDB of a loaded module, once per PDB
internal void
dapd_scan_module_natvis(Arena *arena, D_Entity *module)
{
  if(ses.natvis_skip_pdb) { return; }
  D_Entity *dbg_path = d_entity_child_from_kind(module, D_EntityKind_DebugInfoPath);
  String8 path = dbg_path->string;
  if(path.size < 5 || !str8_match(str8_skip(path, path.size - 4), s(".pdb"), StringMatchFlag_CaseInsensitive)) { return; }
  U64 hash = u64_hash_from_str8(path);
  for(U64 idx = 0; idx < dapd_scanned_pdb_count; idx += 1)
  {
    if(dapd_scanned_pdbs[idx] == hash) { return; }
  }
  if(dapd_scanned_pdb_count >= ArrayCount(dapd_scanned_pdbs)) { return; }
  dapd_scanned_pdbs[dapd_scanned_pdb_count++] = hash;
  Temp scratch = scratch_begin(&arena, 1);
  String8List files = dp_embedded_natvis(scratch.arena, path);
  U64 loaded = 0;
  for(String8Node *n = files.first; n != 0; n = n->next)
  {
    if(nv_load_text(n->string)) { loaded += 1; }
  }
  if(files.node_count != 0)
  {
    dapd_log("natvis", push_str8f(scratch.arena, "%I64u embedded natvis file(s) in %S, %I64u new", (U64)files.node_count, path, loaded));
  }
  scratch_end(scratch);
}

internal void
dapd_bp_rebuild(void)
{
  D_Breakpoint *v = push_array(ses.arena, D_Breakpoint, ses.bp_src_count + 1);
  for EachIndex(idx, ses.bp_src_count)
  {
    DAPD_BpSrc *src = &ses.bp_srcs[idx];
    v[idx].flags = src->data_flags;
    v[idx].size = src->data_size;
    v[idx].id = src->id;
    v[idx].condition = src->condition;
    if(src->resolved_vaddr != 0)
    {
      v[idx].vaddr_expr = push_str8f(ses.arena, "0x%I64x", src->resolved_vaddr);
    }
    else if(src->expr.size != 0)
    {
      B32 is_addr = src->data_flags != 0 || src->expr.str[0] == '&' || char_is_digit(src->expr.str[0], 10);
      v[idx].vaddr_expr = is_addr ? src->expr : push_str8f(ses.arena, "&(%S)", src->expr);
    }
    else
    {
      v[idx].file_path = src->path;
      v[idx].pt = txt_pt((S64)src->line, 1);
    }
  }
  ses.bps.v = v;
  ses.bps.count = ses.bp_src_count;
}

internal U64
dapd_bp_add(String8 path, U64 line, String8 expr)
{
  if(ses.bp_src_count >= DAPD_MAX_BREAKPOINTS)
  {
    return 0;
  }
  DAPD_BpSrc *src = &ses.bp_srcs[ses.bp_src_count];
  MemoryZeroStruct(src);
  src->path = dapd_normalize_path(ses.arena, path);
  src->expr = push_str8_copy(ses.arena, expr);
  src->line = line;
  src->resolved_line = line;
  src->id = ses.next_bp_id++;
  ses.bp_src_count += 1;
  return src->id;
}

// DAP hitCondition: "N" / "==N", ">N", ">=N", "<N", "<=N", "%N" (every Nth hit)
internal B32
dapd_hit_cond_met(String8 cond, U64 hits)
{
  cond = str8_skip_chop_whitespace(cond);
  U64 op_len = 0;
  if(str8_match(str8_prefix(cond, 2), s(">="), 0) || str8_match(str8_prefix(cond, 2), s("<="), 0) || str8_match(str8_prefix(cond, 2), s("=="), 0)) { op_len = 2; }
  else if(cond.size != 0 && (cond.str[0] == '>' || cond.str[0] == '<' || cond.str[0] == '%' || cond.str[0] == '=')) { op_len = 1; }
  String8 op = str8_prefix(cond, op_len);
  U64 n = u64_from_str8(str8_skip_chop_whitespace(str8_skip(cond, op_len)), 10);
  if(str8_match(op, s(">="), 0)) { return hits >= n; }
  if(str8_match(op, s("<="), 0)) { return hits <= n; }
  if(str8_match(op, s(">"), 0))  { return hits > n; }
  if(str8_match(op, s("<"), 0))  { return hits < n; }
  if(str8_match(op, s("%"), 0))  { return n != 0 && hits % n == 0; }
  return hits == n;
}

internal void dapd_emit_output(Arena *arena, char *category, String8 text);

// logpoint message with {expression} parts replaced by their values
internal String8
dapd_format_log_message(Arena *arena, D_Entity *thread, String8 msg)
{
  String8List out = {0};
  for(U64 idx = 0; idx < msg.size;)
  {
    if(msg.str[idx] == '{')
    {
      U64 close = idx + 1;
      while(close < msg.size && msg.str[close] != '}') { close += 1; }
      if(close < msg.size)
      {
        String8 expr = str8_substr(msg, r1u64(idx + 1, close));
        String8 value = {0};
        String8 type = {0};
        char *error = 0;
        if(dapd_eval(arena, thread, 0, expr, &value, &type, &error))
        {
          str8_list_push(arena, &out, value);
        }
        else
        {
          str8_list_pushf(arena, &out, "<%s>", error);
        }
        idx = close + 1;
        continue;
      }
    }
    str8_list_push(arena, &out, str8_substr(msg, r1u64(idx, idx + 1)));
    idx += 1;
  }
  str8_list_push(arena, &out, s("\n"));
  return str8_list_join(arena, &out, 0);
}

// counts a hit on the breakpoint at file:line and says whether the stop should be swallowed
internal void dapd_dap_event(Arena *arena, char *name, String8 body);

internal B32
dapd_bp_resolve(Arena *arena, DAPD_BpSrc *bp, U64 *resolved_line_out)
{
  if(bp->data_flags != 0)
  {
    return 1;
  }
  D_EntityArray modules = d_entity_array_from_kind(D_EntityKind_Module);
  if(modules.count == 0)
  {
    return 0;
  }
  if(bp->path.size != 0)
  {
    String8List candidates = d_possible_path_overrides_from_maps_path(arena, &ses.path_maps, bp->path);
    for(String8Node *cn = candidates.first; cn != 0; cn = cn->next)
    {
      D_LineList lines = d_lines_from_file_path_line_num(arena, cn->string, (S64)bp->line, 1);
      for(D_LineNode *n = lines.first; n != 0; n = n->next)
      {
        for EachIndex(m, modules.count)
        {
          if(di_key_match(d_dbgi_key_from_module(modules.v[m]), n->v.dbgi_key))
          {
            if(resolved_line_out != 0) { *resolved_line_out = (U64)n->v.pt.line; }
            return 1;
          }
        }
      }
    }
    return 0;
  }
  if(bp->expr.size != 0)
  {
    if(char_is_digit(bp->expr.str[0], 10))
    {
      return 1;
    }
    DI_Match match = di_match_from_string(bp->expr, 0, 0, 1, di_key_zero(), 0);
    if(match.section_kind == RDI_SectionKind_Procedures)
    {
      for EachIndex(m, modules.count)
      {
        if(di_key_match(d_dbgi_key_from_module(modules.v[m]), match.key))
        {
          Access *access = access_open();
          RDI_Parsed *rdi = di_rdi_from_key(access, match.key, 1, 0);
          RDI_Symbol *proc = rdi_element_from_name_idx(rdi, Procedures, match.idx);
          U64 voff = rdi_first_voff_from_procedure(rdi, proc);
          if(voff != 0)
          {
            bp->resolved_vaddr = modules.v[m]->vaddr_range.min + voff;
          }
          access_close(access);
          break;
        }
      }
      return 1;
    }
    return match.section_kind != RDI_SectionKind_NULL;
  }
  return 0;
}

internal void
dapd_bp_reverify(Arena *arena)
{
  B32 rebuilt = 0;
  for EachIndex(i, ses.bp_src_count)
  {
    DAPD_BpSrc *bp = &ses.bp_srcs[i];
    if(bp->verified) { continue; }
    U64 resolved_line = bp->line;
    U64 prev_vaddr = bp->resolved_vaddr;
    if(dapd_bp_resolve(arena, bp, &resolved_line))
    {
      bp->verified = 1;
      bp->resolved_line = resolved_line;
      if(bp->resolved_vaddr != prev_vaddr)
      {
        rebuilt = 1;
      }
      if(dapd.dap_mode)
      {
        if(bp->path.size != 0)
        {
          dapd_dap_event(arena, "breakpoint",
                         push_str8f(arena, "\"reason\":\"changed\",\"breakpoint\":{\"id\":%I64u,\"verified\":true,\"line\":%I64u}",
                                    bp->id, resolved_line));
        }
        else
        {
          dapd_dap_event(arena, "breakpoint",
                         push_str8f(arena, "\"reason\":\"changed\",\"breakpoint\":{\"id\":%I64u,\"verified\":true}",
                                    bp->id));
        }
      }
    }
  }
  if(rebuilt)
  {
    ses.bps_dirty = 1;
  }
  if(ses.bps_dirty && !d_ctrl_targets_running())
  {
    ses.bps_dirty = 0;
    dapd_bp_rebuild();
  }
}

internal B32
dapd_hit_should_skip(Arena *arena, D_Entity *thread, U64 bp_id, String8 file, U64 line)
{
  String8 path = file.size != 0 ? dapd_normalize_path(arena, file) : str8_zero();
  for EachIndex(idx, ses.bp_src_count)
  {
    DAPD_BpSrc *src = &ses.bp_srcs[idx];
    if(src->hit_cond.size == 0 && src->log_msg.size == 0 && src->thread_filter_count == 0) { continue; }
    B32 match = (bp_id != 0 && src->id == bp_id) ||
                (bp_id == 0 && src->expr.size == 0 && src->line == line && path.size != 0 && str8_match(src->path, path, StringMatchFlag_CaseInsensitive));
    if(match)
    {
      if(src->thread_filter_count != 0)
      {
        B32 tid_ok = 0;
        for EachIndex(fi, src->thread_filter_count)
        {
          if(src->thread_filter[fi] == thread->id) { tid_ok = 1; break; }
        }
        if(!tid_ok) { return 1; }
      }
      src->hits += 1;
      if(src->hit_cond.size != 0 && !dapd_hit_cond_met(src->hit_cond, src->hits))
      {
        return 1;
      }
      if(src->log_msg.size != 0)
      {
        dapd_emit_output(arena, "console", dapd_format_log_message(arena, thread, src->log_msg));
        return 1;
      }
      return 0;
    }
  }
  return 0;
}

// drops the line breakpoints of one file (0), all function breakpoints (1), all data breakpoints (2), or all instruction breakpoints (3)
internal void
dapd_bp_remove(String8 path, U32 kind)
{
  U64 write = 0;
  for EachIndex(idx, ses.bp_src_count)
  {
    DAPD_BpSrc *src = &ses.bp_srcs[idx];
    B32 is_data = src->data_flags != 0;
    B32 is_inst = src->is_inst;
    B32 is_function = src->expr.size != 0 && !is_data && !is_inst;
    B32 drop = kind == 3 ? is_inst : kind == 2 ? is_data : kind == 1 ? is_function : (!is_function && !is_data && !is_inst && str8_match(src->path, path, StringMatchFlag_CaseInsensitive));
    if(!drop)
    {
      ses.bp_srcs[write] = *src;
      write += 1;
    }
  }
  ses.bp_src_count = write;
}

////////////////////////////////
//~ Launch + Debuggee Output

internal DWORD WINAPI
dapd_pipe_thread(LPVOID param)
{
  DAPD_OutPipe *p = (DAPD_OutPipe *)param;
  HANDLE ov_ev = CreateEventA(0, TRUE, FALSE, 0);
  OVERLAPPED ov = {0};
  ov.hEvent = ov_ev;
  BOOL connected = ConnectNamedPipe(p->pipe, &ov);
  if(!connected)
  {
    DWORD err = GetLastError();
    if(err == ERROR_IO_PENDING)
    {
      HANDLE waits[2] = {ov_ev, p->stop_ev};
      DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
      if(wr != WAIT_OBJECT_0)
      {
        CancelIoEx(p->pipe, &ov);
        CloseHandle(ov_ev);
        return 0;
      }
      DWORD dummy = 0;
      connected = GetOverlappedResult(p->pipe, &ov, &dummy, FALSE);
    }
    else if(err == ERROR_PIPE_CONNECTED)
    {
      connected = TRUE;
    }
  }
  if(connected)
  {
    U8 buf[8192];
    for(;;)
    {
      ResetEvent(ov_ev);
      DWORD got = 0;
      BOOL ok = ReadFile(p->pipe, buf, sizeof(buf), &got, &ov);
      if(!ok)
      {
        DWORD err = GetLastError();
        if(err == ERROR_IO_PENDING)
        {
          HANDLE waits[2] = {ov_ev, p->stop_ev};
          DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
          if(wr != WAIT_OBJECT_0)
          {
            CancelIoEx(p->pipe, &ov);
            break;
          }
          ok = GetOverlappedResult(p->pipe, &ov, &got, FALSE);
        }
      }
      if(!ok || got == 0) { break; }
      DAPD_OutChunk *c = (DAPD_OutChunk *)HeapAlloc(GetProcessHeap(), 0, sizeof(DAPD_OutChunk) + got);
      c->next = 0;
      c->size = got;
      memcpy(c->data, buf, got);
      EnterCriticalSection(&p->lock);
      if(p->tail) { p->tail->next = c; }
      else { p->head = c; }
      p->tail = c;
      LeaveCriticalSection(&p->lock);
      if(dapd_wake) { SetEvent(dapd_wake); }
    }
  }
  InterlockedExchange(&p->eof, 1);
  if(dapd_wake) { SetEvent(dapd_wake); }
  CloseHandle(ov_ev);
  return 0;
}

internal void
dapd_pipe_stop(DAPD_OutPipe *p)
{
  if(p->stop_ev) { SetEvent(p->stop_ev); }
  if(p->thread)
  {
    WaitForSingleObject(p->thread, 500);
    CloseHandle(p->thread);
    p->thread = 0;
  }
  if(p->pipe && p->pipe != INVALID_HANDLE_VALUE)
  {
    CloseHandle(p->pipe);
    p->pipe = 0;
  }
  if(p->stop_ev)
  {
    CloseHandle(p->stop_ev);
    p->stop_ev = 0;
  }
  if(p->lock_inited)
  {
    EnterCriticalSection(&p->lock);
    DAPD_OutChunk *c = p->head;
    p->head = p->tail = 0;
    LeaveCriticalSection(&p->lock);
    while(c)
    {
      DAPD_OutChunk *next = c->next;
      HeapFree(GetProcessHeap(), 0, c);
      c = next;
    }
  }
}

internal void
dapd_pipe_start(DAPD_OutPipe *p, char *category, U64 gen)
{
  dapd_pipe_stop(p);
  if(!p->lock_inited)
  {
    InitializeCriticalSection(&p->lock);
    p->lock_inited = 1;
  }
  p->category = category;
  p->eof = 0;
  snprintf(p->path, sizeof(p->path), "\\\\.\\pipe\\raddbg-dapd-%lu-%llu-%s",
           GetCurrentProcessId(), (unsigned long long)gen, category);
  p->pipe = CreateNamedPipeA(p->path, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
                             PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                             4, 0, 65536, 0, 0);
  p->stop_ev = CreateEventA(0, TRUE, FALSE, 0);
  p->thread = CreateThread(0, 0, dapd_pipe_thread, p, 0, 0);
}

internal void
dapd_launch(String8 exe, String8 args, String8 cwd, B32 stop_on_entry)
{
  ses.pipe_gen += 1;
  dapd_pipe_start(&ses.out_pipe, "stdout", ses.pipe_gen);
  dapd_pipe_start(&ses.err_pipe, "stderr", ses.pipe_gen);
  ses.target.exe = push_str8_copy(ses.arena, exe);
  ses.target.args = push_str8_copy(ses.arena, args);
  ses.target.working_directory = push_str8_copy(ses.arena, cwd);
  ses.target.env = ses.launch_env;
  ses.target.stdout_path = push_str8_copy(ses.arena, str8_cstring(ses.out_pipe.path));
  ses.target.stderr_path = push_str8_copy(ses.arena, str8_cstring(ses.err_pipe.path));
  ses.target.stdin_path = ses.launch_stdin;
  ses.have_target = 1;
  ses.launched = 1;
  dapd_reset_frames();
  D_TargetArray targets = {&ses.target, 1};
  d_cmd(stop_on_entry ? D_CmdKind_LaunchAndStepInto : D_CmdKind_LaunchAndRun, .targets = targets);
}

internal void dapd_dap_event(Arena *arena, char *name, String8 body);

internal void
dapd_emit_output(Arena *arena, char *category, String8 text)
{
  String8 esc = dapd_json_escape(arena, text);
  if(dapd.dap_mode)
  {
    dapd_dap_event(arena, "output", push_str8f(arena, "\"category\":\"%s\",\"output\":\"%S\"", category, esc));
  }
  else
  {
    dapd_emit("{\"event\":\"output\",\"category\":\"%s\",\"text\":\"%S\"}", category, esc);
  }
}

internal void
dapd_drain_pipe(Arena *arena, DAPD_OutPipe *p)
{
  if(!p->lock_inited) { return; }
  EnterCriticalSection(&p->lock);
  DAPD_OutChunk *c = p->head;
  p->head = p->tail = 0;
  LeaveCriticalSection(&p->lock);
  while(c)
  {
    DAPD_OutChunk *next = c->next;
    dapd_emit_output(arena, p->category, str8(c->data, c->size));
    HeapFree(GetProcessHeap(), 0, c);
    c = next;
  }
}

internal void
dapd_drain_output(Arena *arena)
{
  dapd_drain_pipe(arena, &ses.out_pipe);
  dapd_drain_pipe(arena, &ses.err_pipe);
}

internal void
dapd_drain_output_eof(Arena *arena)
{
  HANDLE threads[2];
  DWORD count = 0;
  if(ses.out_pipe.thread) { threads[count++] = ses.out_pipe.thread; }
  if(ses.err_pipe.thread) { threads[count++] = ses.err_pipe.thread; }
  if(count > 0) { WaitForMultipleObjects(count, threads, TRUE, 200); }
  dapd_drain_output(arena);
}

////////////////////////////////
//~ DAP Messages

internal void
dapd_dap_event(Arena *arena, char *name, String8 body)
{
  dapd.seq += 1;
  dapd_send_dap(arena, push_str8f(arena, "{\"seq\":%I64u,\"type\":\"event\",\"event\":\"%s\",\"body\":{%S}}", dapd.seq, name, body));
}

internal void
dapd_dap_respond(Arena *arena, DJ_Node *req, B32 ok, String8 body, String8 message)
{
  dapd.seq += 1;
  String8 command = dapd_json_escape(arena, dj_str(req, "command"));
  String8 json = {0};
  if(ok)
  {
    json = push_str8f(arena, "{\"seq\":%I64u,\"type\":\"response\",\"request_seq\":%I64u,\"success\":true,\"command\":\"%S\",\"body\":{%S}}",
                      dapd.seq, dj_u64(req, "seq", 0), command, body);
  }
  else
  {
    json = push_str8f(arena, "{\"seq\":%I64u,\"type\":\"response\",\"request_seq\":%I64u,\"success\":false,\"command\":\"%S\",\"message\":\"%S\"}",
                      dapd.seq, dj_u64(req, "seq", 0), command, dapd_json_escape(arena, message));
  }
  dapd_send_dap(arena, json);
}

internal D_Entity *
dapd_thread_from_frame_id(U64 frame_id, U64 *frame_idx_out)
{
  if(frame_id == 0 || frame_id > ses.frame_count)
  {
    return &d_entity_nil;
  }
  *frame_idx_out = ses.frame_table[frame_id-1].frame;
  return dapd_thread_from_id(ses.frame_table[frame_id-1].thread, ses.selected_thread);
}

internal String8
dapd_base64_encode(Arena *arena, String8 data)
{
  local_persist char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  U64 cap = ((data.size + 2) / 3) * 4;
  U8 *out = push_array(arena, U8, cap + 1);
  U64 o = 0;
  for(U64 i = 0; i < data.size; i += 3)
  {
    U32 n = (U32)data.str[i] << 16;
    if(i + 1 < data.size) { n |= (U32)data.str[i+1] << 8; }
    if(i + 2 < data.size) { n |= (U32)data.str[i+2]; }
    out[o++] = tbl[(n >> 18) & 63];
    out[o++] = tbl[(n >> 12) & 63];
    out[o++] = i + 1 < data.size ? tbl[(n >> 6) & 63] : '=';
    out[o++] = i + 2 < data.size ? tbl[n & 63] : '=';
  }
  return str8(out, o);
}

internal String8
dapd_base64_decode(Arena *arena, String8 text)
{
  U8 *out = push_array(arena, U8, text.size / 4 * 3 + 3);
  U64 o = 0;
  U32 acc = 0;
  int bits = 0;
  for(U64 i = 0; i < text.size; i += 1)
  {
    U8 c = text.str[i];
    int v = -1;
    if(c >= 'A' && c <= 'Z') { v = c - 'A'; }
    else if(c >= 'a' && c <= 'z') { v = c - 'a' + 26; }
    else if(c >= '0' && c <= '9') { v = c - '0' + 52; }
    else if(c == '+') { v = 62; }
    else if(c == '/') { v = 63; }
    if(v < 0) { continue; }
    acc = (acc << 6) | (U32)v;
    bits += 6;
    if(bits >= 8)
    {
      bits -= 8;
      out[o++] = (U8)(acc >> bits);
    }
  }
  return str8(out, o);
}

internal D_Entity *
dapd_any_process(void)
{
  D_Entity *thread = d_entity_from_handle(ses.selected_thread);
  D_Entity *process = d_entity_ancestor_from_kind(thread, D_EntityKind_Process);
  if(process == &d_entity_nil)
  {
    D_EntityArray processes = d_entity_array_from_kind(D_EntityKind_Process);
    process = processes.count != 0 ? processes.v[0] : &d_entity_nil;
  }
  return process;
}

// memoryReference is a decimal or 0x-prefixed hex address
internal U64
dapd_parse_address(String8 text)
{
  text = str8_skip_chop_whitespace(text);
  if(text.size > 2 && text.str[0] == '0' && (text.str[1] == 'x' || text.str[1] == 'X'))
  {
    return u64_from_str8(str8_skip(text, 2), 16);
  }
  return u64_from_str8(text, 10);
}

internal String8
dapd_quote_arg(Arena *arena, String8 arg)
{
  B32 needs_quotes = arg.size == 0;
  for(U64 idx = 0; idx < arg.size; idx += 1)
  {
    if(arg.str[idx] == ' ' || arg.str[idx] == '\t' || arg.str[idx] == '"')
    {
      needs_quotes = 1;
    }
  }
  if(!needs_quotes)
  {
    return arg;
  }
  String8List parts = {0};
  str8_list_push(arena, &parts, s("\""));
  for(U64 idx = 0; idx < arg.size; idx += 1)
  {
    if(arg.str[idx] == '"') { str8_list_push(arena, &parts, s("\\")); }
    str8_list_push(arena, &parts, str8(arg.str + idx, 1));
  }
  str8_list_push(arena, &parts, s("\""));
  return str8_list_join(arena, &parts, 0);
}

// resolves a variable name inside a container (variablesReference) to a full expression
internal String8
dapd_target_expr(Arena *arena, U64 ref, String8 name, D_Entity **thread_out, U64 *frame_idx_out)
{
  String8 target = name;
  if(ref >= DAPD_VAR_REF_BASE && ref - DAPD_VAR_REF_BASE < ses.var_count)
  {
    U64 pidx = ref - DAPD_VAR_REF_BASE;
    String8 pexpr = ses.var_table[pidx].expr;
    *thread_out = dapd_thread_from_frame_id(ses.var_table[pidx].frame_id, frame_idx_out);
    if(ses.var_table[pidx].parent >= 0 || ses.var_table[pidx].viz) { return str8_zero(); }
    if(name.size != 0 && name.str[0] == '[') { target = push_str8f(arena, "(%S)%S", pexpr, name); }
    else if(name.size != 0 && name.str[0] == '*') { target = push_str8f(arena, "*(%S)", pexpr); }
    else { target = push_str8f(arena, "(%S).%S", pexpr, name); }
  }
  else
  {
    *thread_out = dapd_thread_from_frame_id(ref, frame_idx_out);
  }
  return target;
}

// address and byte size of a memory-backed lvalue, for data breakpoints
internal B32
dapd_lvalue_range(Arena *arena, D_Entity *thread, U64 frame_idx, String8 expr, U64 *addr_out, U64 *size_out, char **error_out)
{
  DAPD_Inspect in = {0};
  if(thread == &d_entity_nil) { *error_out = "no such thread"; return 0; }
  if(d_ctrl_targets_running()) { *error_out = "target is running"; return 0; }
  if(!dapd_inspect_begin(arena, &in, thread, frame_idx, error_out)) { return 0; }
  B32 ok = 0;
  E_Eval eval = e_eval_from_string(expr);
  U64 size = e_type_byte_size_from_key(e_type_key_unwrap(eval.irtree.type_key, E_TypeUnwrapFlag_All));
  D_Entity *space_entity = rd_ctrl_entity_from_eval_space(eval.space);
  if(dapd_eval_has_error(eval)) { *error_out = "cannot evaluate the variable"; }
  else if(eval.irtree.mode != E_Mode_Offset || space_entity->kind != D_EntityKind_Process) { *error_out = "variable is not backed by memory"; }
  else if(size != 1 && size != 2 && size != 4 && size != 8) { *error_out = "data breakpoints need a 1, 2, 4 or 8 byte variable"; }
  else if(eval.value.u64 % size != 0) { *error_out = "variable is not aligned"; }
  else
  {
    *addr_out = eval.value.u64;
    *size_out = size;
    ok = 1;
  }
  dapd_inspect_end(&in);
  return ok;
}

internal String8
dapd_exc_display_name(U32 code)
{
  for(U64 k = 1; k < D_ExceptionCodeKind_COUNT; k += 1)
  {
    if(d_exception_code_kind_code_table[k] == code) { return d_exception_code_kind_display_string_table[k]; }
  }
  if(code == 0xE06D7363u) { return s("C++ Exception"); }
  if(code == 0x80000003u) { return s("Break instruction exception"); }
  return str8_zero();
}

internal void
dapd_exc_enable_code(U32 code, B32 enable)
{
  for(U64 k = 1; k < D_ExceptionCodeKind_COUNT; k += 1)
  {
    if(d_exception_code_kind_code_table[k] == code)
    {
      if(enable) { ses.exception_filters[k/64] |= 1ull << (k%64); }
      else       { ses.exception_filters[k/64] &= ~(1ull << (k%64)); }
      return;
    }
  }
  U64 found = ses.exception_custom_count;
  for EachIndex(i, ses.exception_custom_count)
  {
    if(ses.exception_custom_codes[i] == code) { found = i; break; }
  }
  if(enable && found == ses.exception_custom_count && ses.exception_custom_count < ArrayCount(ses.exception_custom_codes))
  {
    ses.exception_custom_codes[ses.exception_custom_count++] = code;
  }
  else if(!enable && found < ses.exception_custom_count)
  {
    ses.exception_custom_codes[found] = ses.exception_custom_codes[--ses.exception_custom_count];
  }
  if(ses.exception_allow_unknown || ses.exception_custom_count != 0)
  {
    ses.exception_filters[0] |= 1ull;
  }
  else
  {
    ses.exception_filters[0] &= ~1ull;
  }
}

internal B32
dapd_exc_code_from_token(String8 tok, U32 *code_out)
{
  tok = str8_skip_chop_whitespace(tok);
  if(tok.size == 0) { return 0; }
  if(str8_match(tok, s("cpp"), StringMatchFlag_CaseInsensitive) || str8_match(tok, s("c++"), StringMatchFlag_CaseInsensitive))
  {
    *code_out = 0xE06D7363u;
    return 1;
  }
  U64 parsed = 0;
  if(tok.size > 2 && tok.str[0] == '0' && (tok.str[1] == 'x' || tok.str[1] == 'X'))
  {
    if(try_u64_from_str8_c_rules(tok, &parsed)) { *code_out = (U32)parsed; return 1; }
  }
  else if(tok.size >= 6 && str8_is_integer(tok, 16))
  {
    *code_out = (U32)u64_from_str8(tok, 16);
    return 1;
  }
  for(U64 k = 1; k < D_ExceptionCodeKind_COUNT; k += 1)
  {
    if(str8_find_needle(d_exception_code_kind_display_string_table[k], 0, tok, StringMatchFlag_CaseInsensitive) < d_exception_code_kind_display_string_table[k].size)
    {
      *code_out = d_exception_code_kind_code_table[k];
      return 1;
    }
  }
  return 0;
}

internal void
dapd_exc_apply_spec(Arena *arena, String8 spec, B32 enable)
{
  String8List toks = str8_split_by_string_chars(arena, spec, s(",;"), 0);
  for(String8Node *n = toks.first; n != 0; n = n->next)
  {
    U32 code = 0;
    if(dapd_exc_code_from_token(n->string, &code))
    {
      dapd_exc_enable_code(code, enable);
    }
  }
}

internal void
dapd_exc_apply_filter(Arena *arena, String8 filter_id, String8 condition)
{
  if(str8_match(filter_id, s("all"), 0))
  {
    ses.exception_allow_unknown = 1;
    for(U64 k = 0; k < D_ExceptionCodeKind_COUNT; k += 1) { ses.exception_filters[k/64] |= 1ull << (k%64); }
  }
  else if(str8_match(filter_id, s("default"), 0))
  {
    for(U64 k = 0; k < D_ExceptionCodeKind_COUNT; k += 1)
    {
      if(d_exception_code_kind_default_enable_table[k]) { ses.exception_filters[k/64] |= 1ull << (k%64); }
    }
  }
  else if(str8_match(filter_id, s("cpp"), 0))
  {
    dapd_exc_enable_code(0xE06D7363u, 1);
  }
  else if(str8_match(filter_id, s("win32"), 0))
  {
    dapd_exc_apply_spec(arena, condition, 1);
  }
  else
  {
    dapd_exc_apply_spec(arena, filter_id, 1);
  }
  if(condition.size != 0 && !str8_match(filter_id, s("win32"), 0))
  {
    dapd_exc_apply_spec(arena, condition, 1);
  }
}

internal B32
dapd_resolve_attach_pid(Arena *arena, DJ_Node *args, U32 *pid_out, String8 *err_out)
{
  U64 pid = dj_u64(args, "processId", 0);
  if(pid == 0) { pid = dj_u64(args, "pid", 0); }
  if(pid != 0)
  {
    *pid_out = (U32)pid;
    return 1;
  }
  String8 name = dj_str(args, "processName");
  if(name.size == 0) { name = dj_str(args, "program"); }
  if(name.size == 0)
  {
    *err_out = s("attach requires \"processId\", \"pid\", \"processName\", or \"program\"");
    return 0;
  }
  String8 target = str8_skip_last_slash(name);
  String8 target_exe = str8_ends_with(target, s(".exe"), StringMatchFlag_CaseInsensitive)
    ? target : push_str8f(arena, "%S.exe", target);
  U32 self_pid = GetCurrentProcessId();
  U32 matched_pid = 0;
  U64 match_count = 0;
  String8List pids = {0};
  DMN_ProcessIter iter = {0};
  dmn_process_iter_begin(&iter);
  for(DMN_ProcessInfo info = {0}; dmn_process_iter_next(arena, &iter, &info);)
  {
    if(info.pid == self_pid) { continue; }
    if(str8_match(info.name, target, StringMatchFlag_CaseInsensitive) ||
       str8_match(info.name, target_exe, StringMatchFlag_CaseInsensitive))
    {
      matched_pid = info.pid;
      match_count += 1;
      str8_list_pushf(arena, &pids, "%u", info.pid);
    }
  }
  dmn_process_iter_end(&iter);
  if(match_count == 0)
  {
    *err_out = push_str8f(arena, "no running process matching \"%S\"", target);
    return 0;
  }
  if(match_count > 1)
  {
    *err_out = push_str8f(arena, "multiple processes match \"%S\" (pids: %S); specify \"processId\"",
                          target, str8_list_join(arena, &pids, &(StringJoin){.sep = s(", ")}));
    return 0;
  }
  *pid_out = matched_pid;
  return 1;
}

internal void
dapd_apply_session_config(Arena *arena, DJ_Node *args)
{
  ses.auto_download_symbols = dj_bool(args, "autoDownloadSymbols", 0);
  MemoryZeroStruct(&ses.path_maps);
  DJ_Node *sfm = dj_get(args, "sourceFileMap");
  if(sfm != 0 && sfm->kind == DJ_Kind_Obj)
  {
    U64 count = 0;
    for(DJ_Node *c = sfm->first; c != 0; c = c->next)
    {
      if(c->kind == DJ_Kind_Str && c->key.size != 0 && c->str.size != 0) { count += 1; }
    }
    if(count != 0)
    {
      ses.path_maps.v = push_array(ses.arena, D_PathMap, count);
      U64 idx = 0;
      for(DJ_Node *c = sfm->first; c != 0; c = c->next)
      {
        if(c->kind != DJ_Kind_Str || c->key.size == 0 || c->str.size == 0) { continue; }
        String8 src = dapd_normalize_path(ses.arena, c->key);
        String8 dst = dapd_normalize_path(ses.arena, c->str);
        while(src.size > 1 && src.str[src.size - 1] == '/') { src.size -= 1; }
        while(dst.size > 1 && dst.str[dst.size - 1] == '/') { dst.size -= 1; }
        ses.path_maps.v[idx].src = src;
        ses.path_maps.v[idx].dst = dst;
        idx += 1;
      }
      ses.path_maps.count = idx;
    }
  }
  MemoryZeroStruct(&ses.symbol_paths);
  DJ_Node *sp = dj_get(args, "symbolPaths");
  if(sp != 0 && sp->kind == DJ_Kind_Arr)
  {
    for(DJ_Node *c = sp->first; c != 0; c = c->next)
    {
      if(c->kind == DJ_Kind_Str && c->str.size != 0)
      {
        str8_list_push(ses.arena, &ses.symbol_paths, dapd_normalize_path(ses.arena, c->str));
      }
    }
  }
  else if(sp != 0 && sp->kind == DJ_Kind_Str && sp->str.size != 0)
  {
    String8List parts = str8_split(arena, sp->str, (U8 *)";", 1, 0);
    for(String8Node *n = parts.first; n != 0; n = n->next)
    {
      String8 dir = str8_skip_chop_whitespace(n->string);
      if(dir.size != 0) { str8_list_push(ses.arena, &ses.symbol_paths, dapd_normalize_path(ses.arena, dir)); }
    }
  }
  sf_clear();
  sf_state.jmc_enabled = 0;
  if(dj_bool(args, "justMyCode", 0))
  {
    sf_enable_jmc_defaults();
  }
  DJ_Node *sff = dj_get(args, "stepFilterFiles");
  if(sff != 0 && sff->kind == DJ_Kind_Arr)
  {
    for(DJ_Node *c = sff->first; c != 0; c = c->next)
    {
      if(c->kind == DJ_Kind_Str && c->str.size != 0)
      {
        sf_load_file(arena, dapd_normalize_path(arena, c->str), 0);
      }
    }
  }
  ses.natvis_skip_pdb = !dj_bool(args, "natvisFromPdb", 1);
  ses.natvis_hot_reload = dj_bool(args, "natvisHotReload", 0);
  ses.natvis_hot_reload_last_us = 0;
  {
    DJ_Node *nv = dj_get(args, "natvis");
    if(nv != 0 && nv->kind == DJ_Kind_Str) { dapd_load_natvis_path(arena, nv->str, 0, 0, 0, 0); }
    else if(nv != 0 && nv->kind == DJ_Kind_Arr)
    {
      for(DJ_Node *c = nv->first; c != 0; c = c->next)
      {
        if(c->kind == DJ_Kind_Str && c->str.size != 0) { dapd_load_natvis_path(arena, c->str, 0, 0, 0, 0); }
      }
    }
    DJ_Node *vf = dj_get(args, "visualizerFiles");
    if(vf != 0 && vf->kind == DJ_Kind_Arr)
    {
      for(DJ_Node *c = vf->first; c != 0; c = c->next)
      {
        if(c->kind == DJ_Kind_Str && c->str.size != 0) { dapd_load_natvis_path(arena, c->str, 0, 0, 0, 0); }
      }
    }
  }
}

// returns 1 when the host should exit
internal B32
dapd_handle_dap(Arena *arena, String8 text)
{
  DJ_Node *req = dj_parse(arena, text);
  dapd_log("->", text);
  if(req == 0 || !str8_match(dj_str(req, "type"), s("request"), 0))
  {
    return 0;
  }
  String8 cmd = dj_str(req, "command");
  DJ_Node *args = dj_get(req, "arguments");
  String8 none = {0};
  B32 quit = 0;

  if(str8_match(cmd, s("cancel"), 0))
  {
    dapd_dap_respond(arena, req, 1, none, none);
    return 0;
  }
  U64 req_seq = dj_u64(req, "seq", 0);
  if(req_seq != 0 && dapd_cancel_consume(req_seq))
  {
    dapd_dap_respond(arena, req, 0, none, s("cancelled"));
    return 0;
  }
  ses.active_req_seq = req_seq;
  
  ses.value_radix = dj_bool(dj_get(args, "format"), "hex", 0) ? 16 : 10;
  
  if(str8_match(cmd, s("initialize"), 0))
  {
    ses.client_supports_progress = dj_bool(args, "supportsProgressReporting", 0);
    dapd_dap_respond(arena, req, 1,
                     s("\"supportsConfigurationDoneRequest\":true,\"supportsDelayedStackTraceLoading\":true,\"supportsFunctionBreakpoints\":true,\"supportsConditionalBreakpoints\":true,\"supportsHitConditionalBreakpoints\":true,\"supportsLogPoints\":true,\"supportsBreakpointLocationsRequest\":true,\"supportsSetVariable\":true,\"supportsGotoTargetsRequest\":true,\"supportsReadMemoryRequest\":true,\"supportsWriteMemoryRequest\":true,\"supportsMemoryEvent\":true,\"supportsModulesRequest\":true,\"supportsLoadedSourcesRequest\":true,\"supportsDisassembleRequest\":true,\"supportsInstructionBreakpoints\":true,\"supportsDataBreakpoints\":true,\"supportsValueFormattingOptions\":true,\"supportsSteppingGranularity\":true,"
                       "\"supportsEvaluateForHovers\":true,\"supportsTerminateRequest\":true,\"supportsRestartRequest\":true,\"supportsCancelRequest\":true,\"supportsExceptionInfoRequest\":true,\"supportsExceptionFilterOptions\":true,\"supportsExceptionOptions\":true,\"supportsSingleThreadExecutionRequests\":true,\"supportsStepInTargetsRequest\":true,\"supportsSetExpression\":true,\"supportsCompletionsRequest\":true,\"supportsRaddbgExtensions\":true,\"raddbgProtocolVersion\":1,\"supportsRaddbgNatvis\":true,\"supportsRaddbgVisualizers\":true,\"supportsRaddbgStepFilters\":true,\"supportsRaddbgParallelStacks\":true,\"supportsRaddbgThreadControl\":true,\"supportsRaddbgInlineValues\":true,\"supportsRaddbgRunToLine\":true,\"supportsRaddbgDiagnostics\":true,"
                       "\"exceptionBreakpointFilters\":[{\"filter\":\"default\",\"label\":\"Common exceptions (access violation, assert, ...)\",\"default\":false},{\"filter\":\"all\",\"label\":\"All first-chance exceptions\",\"default\":false},{\"filter\":\"cpp\",\"label\":\"C++ exceptions (0xE06D7363)\",\"default\":false},{\"filter\":\"win32\",\"label\":\"Win32 exceptions by code\",\"default\":false,\"supportsCondition\":true,\"conditionDescription\":\"Comma-separated hex codes or names (e.g. 0xC0000005, 0xC0000094)\"}]"), none);
  }
  else if(str8_match(cmd, s("launch"), 0))
  {
    String8 program = dj_str(args, "program");
    if(program.size == 0)
    {
      dapd_dap_respond(arena, req, 0, none, s("launch requires \"program\""));
    }
    else
    {
      String8List arg_list = {0};
      DJ_Node *arg_array = dj_get(args, "args");
      if(arg_array != 0 && arg_array->kind == DJ_Kind_Arr)
      {
        for(DJ_Node *c = arg_array->first; c != 0; c = c->next)
        {
          str8_list_push(arena, &arg_list, dapd_quote_arg(arena, c->str));
        }
      }
      String8 joined = str8_list_join(arena, &arg_list, &(StringJoin){.sep = s(" ")});
      ses.launch_exe = push_str8_copy(ses.arena, program);
      ses.launch_args = push_str8_copy(ses.arena, joined);
      ses.launch_cwd = push_str8_copy(ses.arena, dj_str(args, "cwd"));
      ses.stop_on_entry = dj_bool(args, "stopOnEntry", 0);
      dapd_apply_session_config(arena, args);
      if(dj_bool(args, "natvisAutoDiscover", 1))
      {
        String8 exe_dir = str8_chop_last_slash(dapd_normalize_path(arena, program));
        dapd_load_natvis_dir(arena, exe_dir);
        if(ses.launch_cwd.size != 0) { dapd_load_natvis_dir(arena, ses.launch_cwd); }
      }
      ses.launch_stdin = dapd_normalize_path(ses.arena, dj_str(args, "stdinFile"));
      DJ_Node *stdin_node = dj_get(args, "stdin");
      if(stdin_node != 0 && stdin_node->kind == DJ_Kind_Str)
      {
        char temp_dir[MAX_PATH];
        GetTempPathA(sizeof(temp_dir), temp_dir);
        snprintf(ses.in_path, sizeof(ses.in_path), "%sraddbg-dapd-%lu-in.txt", temp_dir, GetCurrentProcessId());
        HANDLE h = CreateFileA(ses.in_path, GENERIC_WRITE, FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
        if(h != INVALID_HANDLE_VALUE)
        {
          DWORD written = 0;
          WriteFile(h, stdin_node->str.str, (DWORD)stdin_node->str.size, &written, 0);
          CloseHandle(h);
          ses.launch_stdin = dapd_normalize_path(ses.arena, str8_cstring(ses.in_path));
        }
      }
      MemoryZeroStruct(&ses.launch_env);
      DJ_Node *env_obj = dj_get(args, "env");
      if(env_obj != 0 && env_obj->kind == DJ_Kind_Obj)
      {
        for(DJ_Node *c = env_obj->first; c != 0; c = c->next)
        {
          str8_list_push(ses.arena, &ses.launch_env, push_str8f(ses.arena, "%S=%S", c->key, c->str));
        }
      }
      ses.have_target = 1;
      dapd_dap_respond(arena, req, 1, none, none);
      dapd_dap_event(arena, "initialized", none);
    }
  }
  else if(str8_match(cmd, s("setBreakpoints"), 0))
  {
    String8 path = dapd_normalize_path(arena, dj_str(dj_get(args, "source"), "path"));
    if(path.size == 0)
    {
      dapd_dap_respond(arena, req, 0, none, s("source.path is required"));
    }
    else
    {
      dapd_bp_remove(path, 0);

      String8List items = {0};
      DJ_Node *list = dj_get(args, "breakpoints");
      for(DJ_Node *c = (list != 0 ? list->first : 0); c != 0; c = c->next)
      {
        U64 line = dj_u64(c, "line", 0);
        U64 id = dapd_bp_add(path, line, none);
        B32 verified = 0;
        U64 resolved_line = line;
        if(id)
        {
          DAPD_BpSrc *bp = &ses.bp_srcs[ses.bp_src_count-1];
          bp->condition = push_str8_copy(ses.arena, dj_str(c, "condition"));
          bp->hit_cond = push_str8_copy(ses.arena, dj_str(c, "hitCondition"));
          bp->log_msg = push_str8_copy(ses.arena, dj_str(c, "logMessage"));
          verified = dapd_bp_resolve(arena, bp, &resolved_line);
          bp->verified = verified;
          bp->resolved_line = resolved_line;
        }
        str8_list_pushf(arena, &items, "%s{\"id\":%I64u,\"verified\":%s,\"line\":%I64u%s}",
                        items.node_count ? "," : "", id, verified ? "true" : "false", resolved_line,
                        verified ? "" : ",\"reason\":\"pending\"");
      }
      dapd_bp_rebuild();
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"breakpoints\":[%S]", str8_list_join(arena, &items, 0)), none);
    }
  }
  else if(str8_match(cmd, s("breakpointLocations"), 0))
  {
    String8 path = dapd_normalize_path(arena, dj_str(dj_get(args, "source"), "path"));
    U64 start_line = dj_u64(args, "line", 0);
    U64 end_line = dj_u64(args, "endLine", start_line);
    if(end_line < start_line) { end_line = start_line; }
    end_line = Min(end_line, start_line + 256);
    String8List items = {0};
    D_EntityArray modules = d_entity_array_from_kind(D_EntityKind_Module);
    if(path.size != 0 && start_line != 0 && modules.count != 0)
    {
      String8List candidates = d_possible_path_overrides_from_maps_path(arena, &ses.path_maps, path);
      for(String8Node *cn = candidates.first; cn != 0 && items.node_count == 0; cn = cn->next)
      {
        D_LineListArray arr = d_lines_array_from_file_path_line_range(arena, cn->string, r1s64((S64)start_line, (S64)(end_line + 1)), 4);
        for EachIndex(li, arr.count)
        {
          S64 prev_col = -1;
          for(D_LineNode *n = arr.v[li].first; n != 0; n = n->next)
          {
            B32 in_loaded = 0;
            for EachIndex(m, modules.count)
            {
              if(di_key_match(d_dbgi_key_from_module(modules.v[m]), n->v.dbgi_key)) { in_loaded = 1; break; }
            }
            if(!in_loaded) { continue; }
            S64 col = Max(n->v.pt.column, 1);
            if(col == prev_col) { continue; }
            prev_col = col;
            str8_list_pushf(arena, &items, "%s{\"line\":%I64d,\"column\":%I64d}", items.node_count ? "," : "", n->v.pt.line, col);
          }
        }
      }
    }
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"breakpoints\":[%S]", str8_list_join(arena, &items, 0)), none);
  }
  else if(str8_match(cmd, s("setFunctionBreakpoints"), 0))
  {
    dapd_bp_remove(none, 1);
    String8List items = {0};
    DJ_Node *list = dj_get(args, "breakpoints");
    for(DJ_Node *c = (list != 0 ? list->first : 0); c != 0; c = c->next)
    {
      U64 id = dapd_bp_add(none, 0, dj_str(c, "name"));
      B32 verified = 0;
      if(id)
      {
        DAPD_BpSrc *bp = &ses.bp_srcs[ses.bp_src_count-1];
        bp->condition = push_str8_copy(ses.arena, dj_str(c, "condition"));
        bp->hit_cond  = push_str8_copy(ses.arena, dj_str(c, "hitCondition"));
        verified = dapd_bp_resolve(arena, bp, 0);
        bp->verified = verified;
      }
      str8_list_pushf(arena, &items, "%s{\"id\":%I64u,\"verified\":%s%s}",
                      items.node_count ? "," : "", id, verified ? "true" : "false",
                      verified ? "" : ",\"reason\":\"pending\"");
    }
    dapd_bp_rebuild();
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"breakpoints\":[%S]", str8_list_join(arena, &items, 0)), none);
  }
  else if(str8_match(cmd, s("setInstructionBreakpoints"), 0))
  {
    dapd_bp_remove(none, 3);
    String8List items = {0};
    DJ_Node *list = dj_get(args, "breakpoints");
    for(DJ_Node *c = (list != 0 ? list->first : 0); c != 0; c = c->next)
    {
      U64 base = dapd_parse_address(dj_str(c, "instructionReference"));
      S64 off = dj_s64(c, "offset", 0);
      U64 vaddr = base + (U64)off;
      U64 id = 0;
      B32 verified = (base != 0);
      if(verified)
      {
        id = dapd_bp_add(none, 0, push_str8f(arena, "0x%I64x", vaddr));
        if(id != 0)
        {
          DAPD_BpSrc *bp = &ses.bp_srcs[ses.bp_src_count-1];
          bp->is_inst = 1;
          bp->resolved_vaddr = vaddr;
          bp->verified = 1;
          bp->condition = push_str8_copy(ses.arena, dj_str(c, "condition"));
          bp->hit_cond = push_str8_copy(ses.arena, dj_str(c, "hitCondition"));
        }
        else { verified = 0; }
      }
      str8_list_pushf(arena, &items, "%s{\"id\":%I64u,\"verified\":%s,\"instructionReference\":\"0x%I64x\"}",
                      items.node_count ? "," : "", id, verified ? "true" : "false", vaddr);
    }
    dapd_bp_rebuild();
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"breakpoints\":[%S]", str8_list_join(arena, &items, 0)), none);
  }
  else if(str8_match(cmd, s("setExceptionBreakpoints"), 0))
  {
    MemoryZeroArray(ses.exception_filters);
    ses.exception_custom_count = 0;
    ses.exception_allow_unknown = 0;
    DJ_Node *list = dj_get(args, "filters");
    for(DJ_Node *c = (list != 0 ? list->first : 0); c != 0; c = c->next)
    {
      dapd_exc_apply_filter(arena, c->str, str8_zero());
    }
    DJ_Node *opts = dj_get(args, "filterOptions");
    for(DJ_Node *c = (opts != 0 ? opts->first : 0); c != 0; c = c->next)
    {
      dapd_exc_apply_filter(arena, dj_str(c, "filterId"), dj_str(c, "condition"));
    }
    DJ_Node *eopts = dj_get(args, "exceptionOptions");
    for(DJ_Node *c = (eopts != 0 ? eopts->first : 0); c != 0; c = c->next)
    {
      B32 enable = !str8_match(dj_str(c, "breakMode"), s("never"), 0);
      DJ_Node *path = dj_get(c, "path");
      for(DJ_Node *seg = (path != 0 ? path->first : 0); seg != 0; seg = seg->next)
      {
        DJ_Node *names = dj_get(seg, "names");
        for(DJ_Node *n = (names != 0 ? names->first : 0); n != 0; n = n->next)
        {
          dapd_exc_apply_spec(arena, n->str, enable);
        }
      }
    }
    dapd_dap_respond(arena, req, 1, none, none);
  }
  else if(str8_match(cmd, s("exceptionInfo"), 0))
  {
    if(!ses.last_exc.valid)
    {
      dapd_dap_respond(arena, req, 0, none, s("no active exception"));
    }
    else
    {
      U32 code = ses.last_exc.code;
      String8 name = dapd_exc_display_name(code);
      String8 exc_id = push_str8f(arena, "0x%08X", code);
      String8 desc = name.size ? push_str8f(arena, "%S (0x%08x)", name, code) : push_str8f(arena, "exception 0x%08x", code);
      String8 msg = desc;
      if(ses.last_exc.kind == D_ExceptionKind_MemoryRead || ses.last_exc.kind == D_ExceptionKind_MemoryWrite || ses.last_exc.kind == D_ExceptionKind_MemoryExecute)
      {
        char *op = ses.last_exc.kind == D_ExceptionKind_MemoryRead ? "reading" : (ses.last_exc.kind == D_ExceptionKind_MemoryWrite ? "writing" : "executing");
        msg = push_str8f(arena, "%S %s location 0x%I64x", desc, op, ses.last_exc.fault_vaddr);
      }
      String8 type_name = name.size ? name : (ses.last_exc.kind == D_ExceptionKind_CppThrow ? s("C++ Exception") : s("Win32 Exception"));
      dapd_dap_respond(arena, req, 1,
                       push_str8f(arena,
                                  "\"exceptionId\":\"%S\",\"description\":\"%S\",\"breakMode\":\"always\",\"details\":{\"message\":\"%S\",\"typeName\":\"%S\",\"fullTypeName\":\"%S\"}",
                                  exc_id, dapd_json_escape(arena, desc), dapd_json_escape(arena, msg),
                                  dapd_json_escape(arena, type_name), dapd_json_escape(arena, desc)),
                       none);
    }
  }
  else if(str8_match(cmd, s("configurationDone"), 0))
  {
    dapd_dap_respond(arena, req, 1, none, none);
    if(ses.attach_pid != 0 && !ses.launched)
    {
      ses.launched = 1;
      d_cmd(D_CmdKind_Attach, .pid = ses.attach_pid);
    }
    else if(ses.have_target && !ses.launched)
    {
      dapd_launch(ses.launch_exe, ses.launch_args, ses.launch_cwd, ses.stop_on_entry);
    }
  }
  else if(str8_match(cmd, s("attach"), 0))
  {
    U32 pid = 0;
    String8 err = {0};
    if(!dapd_resolve_attach_pid(arena, args, &pid, &err))
    {
      dapd_dap_respond(arena, req, 0, none, err);
    }
    else
    {
      dapd_apply_session_config(arena, args);
      ses.attach_pid = pid;
      dapd_dap_respond(arena, req, 1, none, none);
      dapd_dap_event(arena, "initialized", none);
    }
  }
  else if(str8_match(cmd, s("threads"), 0))
  {
    String8List items = {0};
    D_EntityArray threads = d_entity_array_from_kind(D_EntityKind_Thread);
    for EachIndex(idx, threads.count)
    {
      D_Entity *t = threads.v[idx];
      String8 name = t->string.size != 0 ? t->string : push_str8f(arena, "Thread %I64u", (U64)t->id);
      if(t->is_frozen) { name = push_str8f(arena, "%S (frozen)", name); }
      str8_list_pushf(arena, &items, "%s{\"id\":%I64u,\"name\":\"%S\",\"frozen\":%s,\"flagged\":%s}",
                      idx ? "," : "", t->id, dapd_json_escape(arena, name),
                      t->is_frozen ? "true" : "false",
                      dapd_thread_is_flagged(t->id) ? "true" : "false");
    }
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"threads\":[%S]", str8_list_join(arena, &items, 0)), none);
  }
  else if(str8_match(cmd, s("stackTrace"), 0))
  {
    String8 json = {0};
    U64 total = 0;
    char *error = 0;
    D_Entity *thread = dapd_thread_from_id(dj_u64(args, "threadId", 0), ses.selected_thread);
    if(dapd_stack_json(arena, thread, dj_u64(args, "startFrame", 0), dj_u64(args, "levels", 0), &json, &total, &error))
    {
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"stackFrames\":[%S],\"totalFrames\":%I64u", json, total), none);
    }
    else
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
  }
  else if(str8_match(cmd, s("scopes"), 0))
  {
    U64 frame_id = dj_u64(args, "frameId", 0);
    if(frame_id == 0 || frame_id > ses.frame_count)
    {
      dapd_dap_respond(arena, req, 0, none, s("unknown frame"));
    }
    else
    {
      dapd_dap_respond(arena, req, 1,
                       push_str8f(arena, "\"scopes\":[{\"name\":\"Locals\",\"variablesReference\":%I64u,\"expensive\":false},"
                                         "{\"name\":\"Autos\",\"variablesReference\":%I64u,\"expensive\":false},"
                                         "{\"name\":\"Globals\",\"variablesReference\":%I64u,\"expensive\":true},"
                                         "{\"name\":\"Registers\",\"variablesReference\":%I64u,\"expensive\":true}]",
                                  frame_id, DAPD_AUTOS_REF_BASE + frame_id, DAPD_GLOBALS_REF_BASE + frame_id, DAPD_REG_REF_BASE + frame_id),
                       none);
    }
  }
  else if(str8_match(cmd, s("variables"), 0))
  {
    U64 ref = dj_u64(args, "variablesReference", 0);
    U64 frame_idx = 0;
    String8 json = {0};
    char *error = 0;
    B32 ok = 0;
    if(ref >= DAPD_REG_REF_BASE)
    {
      D_Entity *thread = dapd_thread_from_frame_id(ref - DAPD_REG_REF_BASE, &frame_idx);
      ok = dapd_regs_json(arena, thread, frame_idx, &json, &error);
    }
    else if(ref >= DAPD_GLOBALS_REF_BASE)
    {
      D_Entity *thread = dapd_thread_from_frame_id(ref - DAPD_GLOBALS_REF_BASE, &frame_idx);
      ok = dapd_globals_json(arena, thread, frame_idx, dj_u64(args, "start", 0), dj_u64(args, "count", 0), &json, &error);
    }
    else if(ref >= DAPD_AUTOS_REF_BASE)
    {
      D_Entity *thread = dapd_thread_from_frame_id(ref - DAPD_AUTOS_REF_BASE, &frame_idx);
      ok = dapd_locals_json(arena, thread, frame_idx, &json, &error);
    }
    else if(ref >= DAPD_VAR_REF_BASE)
    {
      U64 var_idx = ref - DAPD_VAR_REF_BASE;
      if(var_idx < ses.var_count)
      {
        D_Entity *thread = dapd_thread_from_frame_id(ses.var_table[var_idx].frame_id, &frame_idx);
        U64 start = dj_u64(args, "start", 0);
        U64 count = dj_u64(args, "count", 0);
        String8 filter = dj_str(args, "filter");
        ok = dapd_children_json(arena, thread, frame_idx, var_idx, start, count, filter, &json, &error);
      }
      else
      {
        error = "unknown variablesReference";
      }
    }
    else
    {
      D_Entity *thread = dapd_thread_from_frame_id(ref, &frame_idx);
      ok = dapd_locals_json(arena, thread, frame_idx, &json, &error);
    }
    if(ok)
    {
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"variables\":[%S]", json), none);
    }
    else
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
  }
  else if(str8_match(cmd, s("setVariable"), 0))
  {
    U64 ref = dj_u64(args, "variablesReference", 0);
    String8 name = dj_str(args, "name");
    String8 val_in = dj_str(args, "value");
    U64 frame_idx = 0;
    D_Entity *thread = &d_entity_nil;
    String8 value = {0};
    String8 type = {0};
    char *error = 0;
    B32 ok = 0;
    if(ref >= DAPD_REG_REF_BASE)
    {
      thread = dapd_thread_from_frame_id(ref - DAPD_REG_REF_BASE, &frame_idx);
      if(frame_idx != 0) { error = "cannot edit registers in non-top frame"; }
      else { ok = dapd_set_reg(arena, thread, name, val_in, &value, &type, &error); }
    }
    else
    {
      U64 eff_ref = ref;
      if(ref >= DAPD_GLOBALS_REF_BASE)    { eff_ref = ref - DAPD_GLOBALS_REF_BASE; }
      else if(ref >= DAPD_AUTOS_REF_BASE) { eff_ref = ref - DAPD_AUTOS_REF_BASE; }
      String8 target = dapd_target_expr(arena, eff_ref, name, &thread, &frame_idx);
      ok = dapd_set_value(arena, thread, frame_idx, target, val_in, &value, &type, &error);
    }
    if(ok)
    {
      dapd_invalidate_eval_cache();
      String8List extra = {0};
      if(dapd_eval_loc_ref != 0)   { str8_list_pushf(arena, &extra, ",\"valueLocationReference\":%I64u", dapd_eval_loc_ref); }
      if(dapd_eval_read_only)      { str8_list_push(arena, &extra, s(",\"presentationHint\":{\"attributes\":[\"readOnly\"]}")); }
      else if(dapd_eval_edit_val.size != 0) { str8_list_pushf(arena, &extra, ",\"editValue\":\"%S\"", dapd_json_escape(arena, dapd_eval_edit_val)); }
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"value\":\"%S\",\"type\":\"%S\",\"variablesReference\":0%S",
                                                 dapd_json_escape(arena, value), dapd_json_escape(arena, type),
                                                 str8_list_join(arena, &extra, 0)), none);
    }
    else
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
  }
  else if(str8_match(cmd, s("setExpression"), 0))
  {
    U64 frame_idx = 0;
    D_Entity *thread = dapd_thread_from_frame_id(dj_u64(args, "frameId", 0), &frame_idx);
    if(thread == &d_entity_nil) { thread = d_entity_from_handle(ses.selected_thread); }
    String8 expr = dapd_expand_obj_ids(arena, dj_str(args, "expression"));
    String8 value = {0};
    String8 type = {0};
    char *error = 0;
    if(dapd_set_value(arena, thread, frame_idx, expr, dj_str(args, "value"), &value, &type, &error))
    {
      String8List extra = {0};
      if(dapd_eval_loc_ref != 0)   { str8_list_pushf(arena, &extra, ",\"valueLocationReference\":%I64u", dapd_eval_loc_ref); }
      if(dapd_eval_read_only)      { str8_list_push(arena, &extra, s(",\"presentationHint\":{\"attributes\":[\"readOnly\"]}")); }
      else if(dapd_eval_edit_val.size != 0) { str8_list_pushf(arena, &extra, ",\"editValue\":\"%S\"", dapd_json_escape(arena, dapd_eval_edit_val)); }
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"value\":\"%S\",\"type\":\"%S\",\"variablesReference\":0%S",
                                                 dapd_json_escape(arena, value), dapd_json_escape(arena, type),
                                                 str8_list_join(arena, &extra, 0)), none);
    }
    else
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
  }
  else if(str8_match(cmd, s("completions"), 0))
  {
    U64 frame_idx = 0;
    D_Entity *thread = dapd_thread_from_frame_id(dj_u64(args, "frameId", 0), &frame_idx);
    if(thread == &d_entity_nil) { thread = d_entity_from_handle(ses.selected_thread); }
    String8 text = dj_str(args, "text");
    U64 col = dj_u64(args, "column", text.size + 1);
    U64 cur = col > 0 ? Min(col - 1, text.size) : text.size;
    String8 before = str8_prefix(text, cur);
    String8List targets = {0};
    DAPD_Inspect in = {0};
    char *error = 0;
    if(thread != &d_entity_nil && !d_ctrl_targets_running() && dapd_inspect_begin(arena, &in, thread, frame_idx, &error))
    {
      // split member access (lhs.rhs or lhs->rhs) vs bare identifier prefix
      U64 tok_start = before.size;
      while(tok_start > 0)
      {
        U8 ch = before.str[tok_start - 1];
        if(char_is_alpha(ch) || char_is_digit(ch, 10) || ch == '_' || ch == '$') { tok_start -= 1; }
        else { break; }
      }
      String8 prefix = str8_skip(before, tok_start);
      B32 is_member = 0;
      String8 lhs = {0};
      if(tok_start >= 1 && before.str[tok_start - 1] == '.')
      {
        is_member = 1;
        lhs = str8_skip_chop_whitespace(str8_prefix(before, tok_start - 1));
      }
      else if(tok_start >= 2 && before.str[tok_start - 2] == '-' && before.str[tok_start - 1] == '>')
      {
        is_member = 1;
        lhs = str8_skip_chop_whitespace(str8_prefix(before, tok_start - 2));
      }
      U64 emitted = 0;
      U64 rep_start = tok_start + 1;
      U64 rep_len = prefix.size;
      if(is_member && lhs.size != 0)
      {
        E_Eval eval = e_eval_from_string(dapd_expand_obj_ids(arena, lhs));
        if(!dapd_eval_has_error(eval))
        {
          E_TypeKey tk = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
          if(e_type_kind_from_key(tk) == E_TypeKind_Ptr) { tk = e_type_key_unwrap(e_type_key_direct(tk), DAPD_UNWRAP_FLAGS); }
          E_MemberArray members = e_type_data_members_from_key__cached(tk);
          for EachIndex(mi, members.count)
          {
            if(emitted >= 64) { break; }
            String8 mn = members.v[mi].name;
            if(mn.size == 0) { continue; }
            if(prefix.size == 0 || str8_match(str8_prefix(mn, prefix.size), prefix, StringMatchFlag_CaseInsensitive))
            {
              String8 esc = dapd_json_escape(arena, mn);
              str8_list_pushf(arena, &targets, "%s{\"label\":\"%S\",\"text\":\"%S\",\"type\":\"field\",\"start\":%I64u,\"length\":%I64u}",
                              targets.node_count ? "," : "", esc, esc, rep_start, rep_len);
              emitted += 1;
            }
          }
        }
      }
      else
      {
        String8List seen = {0};
        if(in.rdi != 0 && in.rdi != &rdi_parsed_nil)
        {
          U64 scope_voff = (frame_idx > 0 && in.voff > 0) ? in.voff - 1 : in.voff;
          U64 scope_idx = rdi_vmap_idx_from_section_kind_voff(in.rdi, RDI_SectionKind_ScopeVMap, scope_voff);
          for(RDI_Scope *sc = rdi_element_from_name_idx(in.rdi, Scopes, scope_idx);
              scope_idx != 0 && emitted < 64;
              scope_idx = sc->parent_scope_idx, sc = rdi_element_from_name_idx(in.rdi, Scopes, scope_idx))
          {
            U32 opl = sc->local_first + sc->local_count;
            for(U32 li = sc->local_first; li < opl && emitted < 64; li += 1)
            {
              RDI_Symbol *loc = rdi_element_from_name_idx(in.rdi, LocalVariables, li);
              U64 nsz = 0; U8 *ns = rdi_string_from_idx(in.rdi, loc->name_string_idx, &nsz);
              String8 nm = str8(ns, nsz);
              if(nm.size == 0) { continue; }
              if(prefix.size != 0 && !str8_match(str8_prefix(nm, prefix.size), prefix, StringMatchFlag_CaseInsensitive)) { continue; }
              B32 dup = 0;
              for(String8Node *sn = seen.first; sn != 0; sn = sn->next) { if(str8_match(sn->string, nm, 0)) { dup = 1; break; } }
              if(dup) { continue; }
              str8_list_push(arena, &seen, nm);
              String8 esc = dapd_json_escape(arena, nm);
              str8_list_pushf(arena, &targets, "%s{\"label\":\"%S\",\"text\":\"%S\",\"type\":\"variable\",\"start\":%I64u,\"length\":%I64u}",
                              targets.node_count ? "," : "", esc, esc, rep_start, rep_len);
              emitted += 1;
            }
          }
        }
        if(ses.ret_val.valid && emitted < 64 &&
           (prefix.size == 0 || str8_match(str8_prefix(s("$ReturnValue"), prefix.size), prefix, StringMatchFlag_CaseInsensitive)))
        {
          str8_list_pushf(arena, &targets, "%s{\"label\":\"$ReturnValue\",\"text\":\"$ReturnValue\",\"type\":\"value\",\"start\":%I64u,\"length\":%I64u}",
                          targets.node_count ? "," : "", rep_start, rep_len);
          emitted += 1;
        }
        for EachIndex(oi, ses.obj_id_count)
        {
          if(emitted >= 64) { break; }
          String8 lbl = push_str8f(arena, "$%I64u", ses.obj_ids[oi].id);
          if(prefix.size == 0 || str8_match(str8_prefix(lbl, prefix.size), prefix, StringMatchFlag_CaseInsensitive))
          {
            str8_list_pushf(arena, &targets, "%s{\"label\":\"%S\",\"text\":\"%S\",\"type\":\"reference\",\"start\":%I64u,\"length\":%I64u}",
                            targets.node_count ? "," : "", lbl, lbl, rep_start, rep_len);
            emitted += 1;
          }
        }
        static char *regs[] = {"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip","eflags"};
        for EachElement(ri, regs)
        {
          if(emitted >= 64) { break; }
          String8 rn = str8_cstring(regs[ri]);
          if(prefix.size == 0 || str8_match(str8_prefix(rn, prefix.size), prefix, StringMatchFlag_CaseInsensitive))
          {
            String8 esc = dapd_json_escape(arena, rn);
            str8_list_pushf(arena, &targets, "%s{\"label\":\"%S\",\"text\":\"%S\",\"type\":\"variable\",\"start\":%I64u,\"length\":%I64u}",
                            targets.node_count ? "," : "", esc, esc, rep_start, rep_len);
            emitted += 1;
          }
        }
      }
      dapd_inspect_end(&in);
    }
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"targets\":[%S]", str8_list_join(arena, &targets, 0)), none);
  }
  else if(str8_match(cmd, s("raddbg/makeObjectId"), 0))
  {
    U64 frame_idx = 0;
    D_Entity *thread = dapd_thread_from_frame_id(dj_u64(args, "frameId", 0), &frame_idx);
    if(thread == &d_entity_nil) { thread = d_entity_from_handle(ses.selected_thread); }
    String8 expr = dapd_expand_obj_ids(arena, dj_str(args, "expression"));
    DAPD_Inspect in = {0};
    char *error = 0;
    if(thread == &d_entity_nil || d_ctrl_targets_running())
    {
      dapd_dap_respond(arena, req, 0, none, s("target unavailable"));
    }
    else if(ses.obj_id_count >= ArrayCount(ses.obj_ids))
    {
      dapd_dap_respond(arena, req, 0, none, s("object ID table full"));
    }
    else if(!dapd_inspect_begin(arena, &in, thread, frame_idx, &error))
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
    else
    {
      E_Eval eval = e_eval_from_string(expr);
      U64 addr = 0;
      String8 tname = {0};
      if(!dapd_eval_has_error(eval))
      {
        E_TypeKey base_k = e_type_key_unwrap(eval.irtree.type_key, DAPD_UNWRAP_FLAGS);
        if(e_type_kind_from_key(base_k) == E_TypeKind_Ptr)
        {
          addr = e_value_eval_from_eval(eval).value.u64;
          tname = e_type_string_from_key(arena, eval.irtree.type_key);
        }
        else if(dapd_eval_memory_ref(eval, &addr))
        {
          tname = push_str8f(arena, "%S *", e_type_string_from_key(arena, eval.irtree.type_key));
        }
      }
      dapd_inspect_end(&in);
      if(addr == 0 || tname.size == 0)
      {
        dapd_dap_respond(arena, req, 0, none, s("expression has no addressable value"));
      }
      else
      {
        U64 oid = ses.obj_id_count + 1;
        ses.obj_ids[ses.obj_id_count].id = oid;
        ses.obj_ids[ses.obj_id_count].addr = addr;
        ses.obj_ids[ses.obj_id_count].type_name = push_str8_copy(ses.arena, tname);
        ses.obj_id_count += 1;
        dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"id\":\"$%I64u\",\"address\":\"0x%I64x\",\"type\":\"%S\"",
                                                   oid, addr, dapd_json_escape(arena, tname)), none);
      }
    }
  }
  else if(str8_match(cmd, s("evaluate"), 0))
  {
    U64 frame_idx = 0;
    D_Entity *thread = dapd_thread_from_frame_id(dj_u64(args, "frameId", 0), &frame_idx);
    if(thread == &d_entity_nil)
    {
      thread = d_entity_from_handle(ses.selected_thread);
    }
    String8 value = {0};
    String8 type = {0};
    char *error = 0;
    String8 context = dj_str(args, "context");
    B32 hex_fmt = dj_bool(dj_get(args, "format"), "hex", 0);
    if(dapd_eval_ex(arena, thread, frame_idx, dj_str(args, "expression"), context, hex_fmt, &value, &type, &error))
    {
      String8List extra = {0};
      if(dapd_eval_has_mem)      { str8_list_pushf(arena, &extra, ",\"memoryReference\":\"0x%I64x\"", dapd_eval_mem_addr); }
      if(dapd_eval_loc_ref != 0) { str8_list_pushf(arena, &extra, ",\"valueLocationReference\":%I64u", dapd_eval_loc_ref); }
      if(dapd_eval_indexed != 0) { str8_list_pushf(arena, &extra, ",\"indexedVariables\":%I64u", dapd_eval_indexed); }
      if(dapd_eval_named != 0)   { str8_list_pushf(arena, &extra, ",\"namedVariables\":%I64u", dapd_eval_named); }
      if(dapd_eval_read_only)    { str8_list_push(arena, &extra, s(",\"presentationHint\":{\"attributes\":[\"readOnly\"]}")); }
      else if(dapd_eval_edit_val.size != 0) { str8_list_pushf(arena, &extra, ",\"editValue\":\"%S\"", dapd_json_escape(arena, dapd_eval_edit_val)); }
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"result\":\"%S\",\"type\":\"%S\",\"variablesReference\":%I64u%S",
                                                 dapd_json_escape(arena, value), dapd_json_escape(arena, type), dapd_eval_ref,
                                                 str8_list_join(arena, &extra, 0)), none);
    }
    else
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
  }
  else if(str8_match(cmd, s("locations"), 0))
  {
    U64 loc_ref = dj_u64(args, "locationReference", 0);
    if(loc_ref == 0 || loc_ref > ses.loc_count)
    {
      dapd_dap_respond(arena, req, 0, none, s("invalid locationReference"));
    }
    else
    {
      D_Entity *process = d_entity_from_handle(ses.loc_table[loc_ref - 1].process);
      U64 vaddr = dapd_resolve_code_vaddr(process, ses.loc_table[loc_ref - 1].vaddr);
      String8 file = {0};
      S64 line = 0;
      S64 col = 0;
      if(process != &d_entity_nil && dapd_line_col_from_vaddr(arena, process, vaddr, &file, &line, &col))
      {
        String8 name = str8_skip_last_slash(file);
        String8 col_part = (col > 0) ? push_str8f(arena, ",\"column\":%I64d", col) : str8_zero();
        dapd_dap_respond(arena, req, 1,
                         push_str8f(arena, "\"source\":{\"name\":\"%S\",\"path\":\"%S\"},\"line\":%I64d%S",
                                    dapd_json_escape(arena, name), dapd_json_escape(arena, file), line, col_part),
                         none);
      }
      else
      {
        dapd_dap_respond(arena, req, 0, none, s("no source location for reference"));
      }
    }
  }
  else if(str8_match(cmd, s("continue"), 0) || str8_match(cmd, s("next"), 0) || str8_match(cmd, s("stepIn"), 0) ||
          str8_match(cmd, s("stepOut"), 0) || str8_match(cmd, s("pause"), 0))
  {
    D_Entity *thread = dapd_thread_from_id(dj_u64(args, "threadId", 0), ses.selected_thread);
    D_CmdKind kind = D_CmdKind_Continue;
    if(str8_match(cmd, s("next"), 0))         { kind = D_CmdKind_StepOverLine; }
    else if(str8_match(cmd, s("stepIn"), 0))  { kind = D_CmdKind_StepIntoLine; }
    else if(str8_match(cmd, s("stepOut"), 0)) { kind = D_CmdKind_StepOut; }
    else if(str8_match(cmd, s("pause"), 0))   { kind = D_CmdKind_Halt; }
    if(str8_match(dj_str(args, "granularity"), s("instruction"), 0))
    {
      if(kind == D_CmdKind_StepOverLine) { kind = D_CmdKind_StepOverInst; }
      else if(kind == D_CmdKind_StepIntoLine) { kind = D_CmdKind_StepIntoInst; }
    }
    B32 single_thread = dj_bool(args, "singleThread", 0);
    U64 step_target_id = str8_match(cmd, s("stepIn"), 0) ? dj_u64(args, "targetId", 0) : 0;
    U64 step_target_vaddr = 0;
    if(step_target_id != 0)
    {
      for EachIndex(ti, ses.step_in_target_count)
      {
        if(ses.step_in_targets[ti].id == step_target_id)
        {
          step_target_vaddr = ses.step_in_targets[ti].target_vaddr ? ses.step_in_targets[ti].target_vaddr : ses.step_in_targets[ti].call_vaddr;
          break;
        }
      }
    }
    if(kind != D_CmdKind_Halt && d_ctrl_targets_running())
    {
      dapd_dap_respond(arena, req, 0, none, s("target is running"));
    }
    else
    {
      if(kind != D_CmdKind_Halt) { dapd_reset_frames(); }
      if(single_thread && kind != D_CmdKind_Halt && thread != &d_entity_nil)
      {
        dapd_single_thread_freeze_siblings(thread);
      }
      ses.auto_out_budget = (kind == D_CmdKind_StepOverLine || kind == D_CmdKind_StepIntoLine || kind == D_CmdKind_StepOut) ? 16 : 0;
      ses.last_step_kind = kind;
      if(kind == D_CmdKind_StepOut)
      {
        ses.ret_val.valid = 0;
        dapd_capture_pending_return(arena, thread);
      }
      else if(kind != D_CmdKind_Halt)
      {
        ses.ret_val.valid = 0;
        ses.pending_ret.pending = 0;
      }
      if(kind != D_CmdKind_Halt && kind != D_CmdKind_Continue)
      {
        ses.perf.step_issue_us = dapd_now_us();
        ses.perf.step_pending = 1;
      }
      else
      {
        ses.perf.step_pending = 0;
      }
      if(step_target_vaddr != 0)
      {
        ses.auto_out_budget = 0;
        d_cmd(D_CmdKind_RunToLine, .thread = thread->handle, .vaddr = step_target_vaddr);
      }
      else
      {
        d_cmd(kind, .thread = thread->handle);
      }
      String8 all_cont = single_thread ? s("false") : s("true");
      dapd_dap_respond(arena, req, 1, str8_match(cmd, s("continue"), 0) ? push_str8f(arena, "\"allThreadsContinued\":%S", all_cont) : none, none);
      if(kind != D_CmdKind_Halt)
      {
        dapd_dap_event(arena, "continued", push_str8f(arena, "\"threadId\":%I64u,\"allThreadsContinued\":%S", (U64)thread->id, all_cont));
      }
    }
  }
  else if(str8_match(cmd, s("raddbg/runToLine"), 0))
  {
    D_Entity *thread = dapd_thread_from_id(dj_u64(args, "threadId", 0), ses.selected_thread);
    String8 raw_path = dj_str(dj_get(args, "source"), "path");
    String8 path = raw_path.size != 0 ? dapd_normalize_path(arena, raw_path) : str8_zero();
    U64 line = dj_u64(args, "line", 0);
    U64 col = dj_u64(args, "column", 0);
    String8 inst_ref = dj_str(args, "instructionReference");
    U64 vaddr = inst_ref.size != 0 ? dapd_parse_address(inst_ref) : dj_u64(args, "vaddr", 0);
    B32 single_thread = dj_bool(args, "singleThread", 0);
    if(d_ctrl_targets_running())
    {
      dapd_dap_respond(arena, req, 0, none, s("target is running"));
    }
    else if(thread == &d_entity_nil)
    {
      dapd_dap_respond(arena, req, 0, none, s("no such thread"));
    }
    else if(path.size == 0 && vaddr == 0)
    {
      dapd_dap_respond(arena, req, 0, none, s("runToLine requires source.path + line or instructionReference"));
    }
    else
    {
      if(path.size != 0 && ses.path_maps.count != 0)
      {
        String8List cands = d_possible_path_overrides_from_maps_path(arena, &ses.path_maps, path);
        if(cands.first != 0) { path = cands.first->string; }
      }
      dapd_reset_frames();
      if(single_thread) { dapd_single_thread_freeze_siblings(thread); }
      ses.auto_out_budget = 0;
      ses.perf.step_issue_us = dapd_now_us();
      ses.perf.step_pending = 1;
      d_cmd(D_CmdKind_RunToLine, .thread = thread->handle, .file_path = path, .line_num = line, .column_num = col, .vaddr = vaddr);
      dapd_dap_respond(arena, req, 1, none, none);
      dapd_dap_event(arena, "continued", push_str8f(arena, "\"threadId\":%I64u,\"allThreadsContinued\":%s", (U64)thread->id, single_thread ? "false" : "true"));
    }
  }
  else if(str8_match(cmd, s("raddbg/loadStepFilters"), 0))
  {
    if(dj_bool(args, "replace", 0))
    {
      sf_clear();
    }
    DJ_Node *jmc = dj_get(args, "justMyCode");
    if(jmc != 0 && jmc->kind == DJ_Kind_Bool)
    {
      if(jmc->b) { sf_enable_jmc_defaults(); }
      else { sf_disable_jmc_defaults(); }
    }
    String8List diags = {0};
    DJ_Node *paths = dj_get(args, "paths");
    if(paths != 0 && paths->kind == DJ_Kind_Arr)
    {
      for(DJ_Node *c = paths->first; c != 0; c = c->next)
      {
        if(c->kind != DJ_Kind_Str || c->str.size == 0) { continue; }
        String8 norm = dapd_normalize_path(arena, c->str);
        String8 diag = {0};
        sf_load_file(arena, norm, &diag);
        if(diag.size != 0)
        {
          str8_list_pushf(arena, &diags, "%s{\"file\":\"%S\",\"line\":1,\"column\":1,\"severity\":\"warning\",\"message\":\"%S\"}",
                          diags.node_count ? "," : "", dapd_json_escape(arena, norm), dapd_json_escape(arena, diag));
        }
      }
    }
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"ruleCount\":%I64u,\"diagnostics\":[%S]", sf_active_rule_count(), str8_list_join(arena, &diags, 0)), none);
  }
  else if(str8_match(cmd, s("stepInTargets"), 0))
  {
    U64 frame_id = dj_u64(args, "frameId", 0);
    U64 frame_idx = 0;
    D_Entity *thread = dapd_thread_from_frame_id(frame_id, &frame_idx);
    D_Entity *process = d_entity_ancestor_from_kind(thread, D_EntityKind_Process);
    String8List items = {0};
    ses.step_in_target_count = 0;
    if(thread != &d_entity_nil && process != &d_entity_nil && !d_ctrl_targets_running())
    {
      DAPD_Inspect in = {0};
      in.access = access_open();
      in.thread = thread;
      in.process = process;
      if(dapd_call_stack_fetch(in.access, thread, &in.call_stack) && frame_idx < in.call_stack.concrete_frames_count)
      {
        U64 rip = dapd_frame_rip(&in, frame_idx);
        String8 cur_file = {0};
        S64 cur_line = 0;
        B32 has_line = dapd_line_from_vaddr(arena, process, rip, &cur_file, &cur_line);
        U64 scan_len = 512;
        D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(rip, rip + scan_len), 1, now_time_us()+2000000);
        Arch arch = thread->arch;
        U64 a = rip;
        U64 limit = rip + slice.data.size;
        while(a < limit && ses.step_in_target_count < ArrayCount(ses.step_in_targets))
        {
          if(a > rip && has_line)
          {
            String8 f = {0};
            S64 l = 0;
            if(dapd_line_from_vaddr(arena, process, a, &f, &l) && (l != cur_line || !str8_match(f, cur_file, StringMatchFlag_CaseInsensitive)))
            {
              break;
            }
          }
          DASM_Inst inst = dasm_inst_from_code(arena, arch, a, str8_skip(slice.data, a - rip), DASM_Syntax_Intel);
          if(inst.size == 0) { break; }
          if(inst.flags & DASM_InstFlag_Call)
          {
            U64 dst = inst.dst_vaddr;
            if(dst != 0)
            {
              // follow single incremental-link JMP thunk (E9 rel32) if present
              D_ProcessMemorySlice ts = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(dst, dst + 16), 1, now_time_us()+2000000);
              if(ts.data.size >= 5 && ts.data.str[0] == 0xE9)
              {
                DASM_Inst j = dasm_inst_from_code(arena, arch, dst, ts.data, DASM_Syntax_Intel);
                if((j.flags & DASM_InstFlag_UnconditionalJump) && j.dst_vaddr != 0) { dst = j.dst_vaddr; }
              }
            }
            String8 label = inst.string;
            if(dst != 0)
            {
              D_Entity *cmod = d_module_from_process_vaddr(process, dst);
              RDI_Parsed *crdi = di_rdi_from_key(in.access, d_dbgi_key_from_module(cmod), 1, 0);
              String8 pname = dapd_proc_name_from_voff(arena, crdi, d_voff_from_vaddr(cmod, dst));
              if(pname.size != 0) { label = pname; }
            }
            U64 tid = ses.step_in_target_count + 1;
            ses.step_in_targets[ses.step_in_target_count].id = tid;
            ses.step_in_targets[ses.step_in_target_count].call_vaddr = a;
            ses.step_in_targets[ses.step_in_target_count].target_vaddr = dst;
            ses.step_in_target_count += 1;
            str8_list_pushf(arena, &items, "%s{\"id\":%I64u,\"label\":\"%S\",\"line\":%I64d}",
                            items.node_count ? "," : "", tid, dapd_json_escape(arena, label), cur_line);
          }
          if(inst.flags & (DASM_InstFlag_Return|DASM_InstFlag_UnconditionalJump)) { break; }
          a += inst.size;
        }
      }
      access_close(in.access);
    }
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"targets\":[%S]", str8_list_join(arena, &items, 0)), none);
  }
  else if(str8_match(cmd, s("raddbg/parallelStacks"), 0))
  {
    String8 body = {0};
    char *error = 0;
    if(dapd_parallel_stacks_json(arena, args, &body, &error))
    {
      dapd_dap_respond(arena, req, 1, body, none);
    }
    else
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
  }
  else if(str8_match(cmd, s("raddbg/inlineValues"), 0))
  {
    U64 frame_id = dj_u64(args, "frameId", 0);
    U64 frame_idx = 0;
    D_Entity *thread = dapd_thread_from_frame_id(frame_id, &frame_idx);
    U64 start_line = dj_u64(args, "startLine", 1);
    U64 end_line = dj_u64(args, "endLine", 0);
    U64 max_per_line = dj_u64(args, "maxItemsPerLine", 4);
    U64 max_val_len = dj_u64(args, "maxValueLength", 80);
    DAPD_Inspect in = {0};
    char *error = 0;
    if(thread == &d_entity_nil)
    {
      dapd_dap_respond(arena, req, 0, none, s("no such thread"));
    }
    else if(d_ctrl_targets_running())
    {
      dapd_dap_respond(arena, req, 0, none, s("target is running"));
    }
    else if(!dapd_inspect_begin(arena, &in, thread, frame_idx, &error))
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
    else
    {
      String8List items = {0};
      DJ_Node *idents = dj_get(args, "identifiers");
      if(idents != 0 && idents->kind == DJ_Kind_Arr && idents->first != 0)
      {
        struct { U64 line; U64 count; } line_counts[256] = {0};
        U64 lc_len = 0;
        for(DJ_Node *c = idents->first; c != 0; c = c->next)
        {
          if(dapd_active_cancelled()) { break; }
          U64 line = dj_u64(c, "line", 0);
          String8 name = dj_str(c, "name");
          if(name.size == 0) { continue; }
          if(line < start_line || (end_line != 0 && line > end_line)) { continue; }
          U64 *cnt = 0;
          for EachIndex(li, lc_len)
          {
            if(line_counts[li].line == line) { cnt = &line_counts[li].count; break; }
          }
          if(cnt == 0 && lc_len < ArrayCount(line_counts))
          {
            line_counts[lc_len].line = line;
            cnt = &line_counts[lc_len].count;
            lc_len += 1;
          }
          if(cnt != 0 && max_per_line != 0 && *cnt >= max_per_line) { continue; }
          if(dapd_inline_item_push(arena, frame_id, line, name, max_val_len, &items) && cnt != 0)
          {
            *cnt += 1;
          }
        }
      }
      else if(in.rdi != 0 && in.rdi != &rdi_parsed_nil)
      {
        String8 cur_file = {0};
        S64 cur_line = 0;
        U64 rip = dapd_frame_rip(&in, frame_idx);
        dapd_line_from_vaddr(arena, in.process, (frame_idx > 0 ? rip - 1 : rip), &cur_file, &cur_line);
        DJ_Node *src_node = dj_get(args, "source");
        String8 req_path = (src_node != 0) ? dj_str(src_node, "path") : str8_zero();
        String8 src_path = req_path.size != 0 ? req_path : cur_file;
        String8 src_data = {0};
        if(src_path.size != 0)
        {
          FileProperties props = properties_from_file_path(src_path);
          U64 mtime = props.modified;
          if(mtime != 0 && ses.inline_src_arena != 0 && ses.inline_src_mtime == mtime &&
             str8_match(ses.inline_src_path, src_path, StringMatchFlag_CaseInsensitive|StringMatchFlag_SlashInsensitive))
          {
            src_data = ses.inline_src_data;
          }
          else if(mtime != 0)
          {
            if(ses.inline_src_arena == 0) { ses.inline_src_arena = arena_alloc(); }
            else { arena_clear(ses.inline_src_arena); }
            ses.inline_src_path = push_str8_copy(ses.inline_src_arena, src_path);
            ses.inline_src_mtime = mtime;
            ses.inline_src_data = data_from_file_path(ses.inline_src_arena, src_path);
            src_data = ses.inline_src_data;
          }
          else
          {
            src_data = data_from_file_path(arena, src_path);
          }
        }
        String8 visible_slice = {0};
        U64 vis_start_pos = 0;
        if(src_data.size != 0)
        {
          U64 ln = 1;
          U64 pos = 0;
          U64 v_begin = src_data.size;
          U64 v_end = src_data.size;
          while(pos < src_data.size && (end_line == 0 || ln <= end_line))
          {
            if(ln == start_line) { v_begin = pos; }
            while(pos < src_data.size && src_data.str[pos] != '\n') { pos += 1; }
            if(pos < src_data.size && src_data.str[pos] == '\n') { pos += 1; }
            if(ln >= start_line) { v_end = pos; }
            ln += 1;
          }
          if(v_begin < v_end)
          {
            vis_start_pos = v_begin;
            visible_slice = str8(src_data.str + v_begin, v_end - v_begin);
          }
        }
        typedef struct { String8 name; String8 esc_name; String8 esc_val; String8 esc_type; B32 changed; U64 ref; } DAPD_InlineLocal;
        DAPD_InlineLocal locals[128];
        U64 local_count = 0;
        if(ses.locals_cache_frame == frame_id && ses.locals_cache_count > 0)
        {
          for EachIndex(ci, ses.locals_cache_count)
          {
            if(local_count >= ArrayCount(locals)) { break; }
            DAPD_CachedLocal *cl = &ses.locals_cache[ci];
            if(!cl->inline_ok) { continue; }
            if(src_data.size != 0 && !dapd_line_contains_ident(visible_slice, cl->name)) { continue; }
            String8 value = cl->inline_val;
            if(max_val_len != 0 && value.size > max_val_len)
            {
              value = push_str8f(arena, "%S...", str8_prefix(value, max_val_len > 3 ? max_val_len - 3 : max_val_len));
            }
            locals[local_count].name = cl->name;
            locals[local_count].esc_name = dapd_json_escape(arena, cl->name);
            locals[local_count].esc_val = dapd_json_escape(arena, value);
            locals[local_count].esc_type = dapd_json_escape(arena, cl->type);
            locals[local_count].changed = cl->changed;
            locals[local_count].ref = cl->ref;
            local_count += 1;
          }
        }
        else
        {
        U64 scope_voff = (frame_idx > 0 && in.voff > 0) ? in.voff - 1 : in.voff;
        U64 scope_idx = rdi_vmap_idx_from_section_kind_voff(in.rdi, RDI_SectionKind_ScopeVMap, scope_voff);
        for(RDI_Scope *scope = rdi_element_from_name_idx(in.rdi, Scopes, scope_idx);
            scope_idx != 0 && local_count < ArrayCount(locals);
            scope_idx = scope->parent_scope_idx, scope = rdi_element_from_name_idx(in.rdi, Scopes, scope_idx))
        {
          U32 opl = scope->local_first + scope->local_count;
          for(U32 local_idx = scope->local_first; local_idx < opl && local_count < ArrayCount(locals); local_idx += 1)
          {
            if(dapd_active_cancelled()) { break; }
            RDI_Symbol *local = rdi_element_from_name_idx(in.rdi, LocalVariables, local_idx);
            U64 name_size = 0;
            U8 *name_str = rdi_string_from_idx(in.rdi, local->name_string_idx, &name_size);
            String8 name = str8(name_str, name_size);
            if(name.size == 0) { continue; }
            if(src_data.size != 0 && !dapd_line_contains_ident(visible_slice, name)) { continue; }
            B32 shadowed = 0;
            for EachIndex(k, local_count) { if(str8_match(locals[k].name, name, 0)) { shadowed = 1; break; } }
            if(shadowed) { continue; }
            E_Eval eval = e_eval_from_string(name);
            if(dapd_eval_has_error(eval)) { continue; }
            String8 value = {0};
            if(!dapd_inline_value_format(arena, eval, &value)) { continue; }
            B32 changed = dapd_delta_check(frame_id, name, value);
            if(max_val_len != 0 && value.size > max_val_len)
            {
              value = push_str8f(arena, "%S...", str8_prefix(value, max_val_len > 3 ? max_val_len - 3 : max_val_len));
            }
            U64 ref = 0;
            if(dapd_type_is_expandable(eval.irtree.type_key) || dapd_natvis_expandable(arena, eval))
            {
              U64 idx = dapd_entry_new(frame_id, -1, name, 0);
              if(idx != max_U64) { ref = DAPD_VAR_REF_BASE + idx; }
            }
            locals[local_count].name = name;
            locals[local_count].esc_name = dapd_json_escape(arena, name);
            locals[local_count].esc_val = dapd_json_escape(arena, value);
            locals[local_count].esc_type = dapd_json_escape(arena, e_type_string_from_key(arena, eval.irtree.type_key));
            locals[local_count].changed = changed;
            locals[local_count].ref = ref;
            local_count += 1;
          }
        }
        }
        if(visible_slice.size != 0 && local_count != 0)
        {
          U64 ln = start_line;
          U64 pos = vis_start_pos;
          U64 slice_end = vis_start_pos + visible_slice.size;
          while(pos < slice_end && (end_line == 0 || ln <= end_line))
          {
            U64 line_start = pos;
            while(pos < slice_end && src_data.str[pos] != '\n') { pos += 1; }
            U64 line_end = pos;
            if(line_end > line_start && src_data.str[line_end - 1] == '\r') { line_end -= 1; }
            if(pos < slice_end && src_data.str[pos] == '\n') { pos += 1; }
            String8 line_str = str8(src_data.str + line_start, line_end - line_start);
            U64 line_emitted = 0;
            for EachIndex(k, local_count)
            {
              if(max_per_line != 0 && line_emitted >= max_per_line) { break; }
              if(dapd_line_contains_ident(line_str, locals[k].name))
              {
                str8_list_pushf(arena, &items, "%s{\"line\":%I64u,\"name\":\"%S\",\"value\":\"%S\",\"type\":\"%S\",\"changed\":%s,\"variablesReference\":%I64u}",
                                items.node_count ? "," : "", ln, locals[k].esc_name, locals[k].esc_val,
                                locals[k].esc_type, locals[k].changed ? "true" : "false", locals[k].ref);
                line_emitted += 1;
              }
            }
            ln += 1;
          }
        }
        else if(cur_line > 0 && (U64)cur_line >= start_line && (end_line == 0 || (U64)cur_line <= end_line))
        {
          for EachIndex(k, local_count)
          {
            str8_list_pushf(arena, &items, "%s{\"line\":%I64u,\"name\":\"%S\",\"value\":\"%S\",\"type\":\"%S\",\"changed\":%s,\"variablesReference\":%I64u}",
                            items.node_count ? "," : "", (U64)cur_line, locals[k].esc_name, locals[k].esc_val,
                            locals[k].esc_type, locals[k].changed ? "true" : "false", locals[k].ref);
          }
        }
      }
      dapd_inspect_end(&in);
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"items\":[%S]", str8_list_join(arena, &items, 0)), none);
    }
  }
  else if(str8_match(cmd, s("dataBreakpointInfo"), 0))
  {
    U64 ref = dj_u64(args, "variablesReference", 0);
    if(ref == 0) { ref = dj_u64(args, "frameId", 0); }
    String8 name = dj_str(args, "name");
    U64 frame_idx = 0;
    D_Entity *thread = &d_entity_nil;
    String8 target = dapd_target_expr(arena, ref, name, &thread, &frame_idx);
    U64 addr = 0, size = 0;
    char *error = 0;
    if(dapd_lvalue_range(arena, thread, frame_idx, target, &addr, &size, &error))
    {
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"dataId\":\"0x%I64x:%I64u\",\"description\":\"%S\",\"accessTypes\":[\"write\",\"readWrite\"],\"canPersist\":false",
                                                 addr, size, dapd_json_escape(arena, name)), none);
    }
    else
    {
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"dataId\":null,\"description\":\"%S\"", dapd_json_escape(arena, str8_cstring(error))), none);
    }
  }
  else if(str8_match(cmd, s("setDataBreakpoints"), 0))
  {
    dapd_bp_remove(none, 2);
    String8List items = {0};
    DJ_Node *list = dj_get(args, "breakpoints");
    for(DJ_Node *c = (list != 0 ? list->first : 0); c != 0; c = c->next)
    {
      String8 data_id = dj_str(c, "dataId");
      U64 colon = str8_find_needle(data_id, 0, s(":"), 0);
      U64 size = colon < data_id.size ? u64_from_str8(str8_skip(data_id, colon+1), 10) : 0;
      U64 id = size != 0 ? dapd_bp_add(none, 0, str8_prefix(data_id, colon)) : 0;
      if(id)
      {
        DAPD_BpSrc *src = &ses.bp_srcs[ses.bp_src_count-1];
        src->data_size = size;
        src->data_flags = str8_match(dj_str(c, "accessType"), s("readWrite"), 0) ? (D_BreakpointFlag_BreakOnRead|D_BreakpointFlag_BreakOnWrite) : D_BreakpointFlag_BreakOnWrite;
        src->condition = push_str8_copy(ses.arena, dj_str(c, "condition"));
        src->hit_cond  = push_str8_copy(ses.arena, dj_str(c, "hitCondition"));
        src->verified = 1;
      }
      str8_list_pushf(arena, &items, "%s{\"id\":%I64u,\"verified\":%s}", items.node_count ? "," : "", id, id ? "true" : "false");
    }
    dapd_bp_rebuild();
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"breakpoints\":[%S]", str8_list_join(arena, &items, 0)), none);
  }
  else if(str8_match(cmd, s("freezeThread"), 0) || str8_match(cmd, s("thawThread"), 0) ||
          str8_match(cmd, s("raddbg/freezeThread"), 0) || str8_match(cmd, s("raddbg/thawThread"), 0))
  {
    B32 do_freeze = str8_match(cmd, s("freezeThread"), 0) || str8_match(cmd, s("raddbg/freezeThread"), 0);
    D_CmdKind kind = do_freeze ? D_CmdKind_FreezeThread : D_CmdKind_ThawThread;
    String8List affected = {0};
    DJ_Node *arr = dj_get(args, "threadIds");
    if(arr && arr->kind == DJ_Kind_Arr)
    {
      for(DJ_Node *c = arr->first; c != 0; c = c->next)
      {
        U64 tid = (c->kind == DJ_Kind_Num) ? (U64)c->num : 0;
        D_Entity *thread = dapd_thread_from_id(tid, (D_Handle){0});
        if(thread != &d_entity_nil)
        {
          d_cmd(kind, .entity = thread->handle);
          thread->is_frozen = do_freeze;
          str8_list_pushf(arena, &affected, "%s%I64u", affected.node_count ? "," : "", thread->id);
        }
      }
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"affected\":[%S]", str8_list_join(arena, &affected, 0)), none);
    }
    else
    {
      D_Entity *thread = dapd_thread_from_id(dj_u64(args, "threadId", 0), ses.selected_thread);
      if(thread == &d_entity_nil)
      {
        dapd_dap_respond(arena, req, 0, none, s("no such thread"));
      }
      else
      {
        d_cmd(kind, .entity = thread->handle);
        thread->is_frozen = do_freeze;
        dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"affected\":[%I64u]", thread->id), none);
      }
    }
  }
  else if(str8_match(cmd, s("raddbg/flagThread"), 0))
  {
    U64 tid = dj_u64(args, "threadId", 0);
    B32 flagged = dj_bool(args, "flagged", 1);
    D_Entity *thread = dapd_thread_from_id(tid, ses.selected_thread);
    if(thread == &d_entity_nil)
    {
      dapd_dap_respond(arena, req, 0, none, s("no such thread"));
    }
    else
    {
      U64 eid = thread->id;
      U64 found = ses.flagged_thread_count;
      for EachIndex(i, ses.flagged_thread_count)
      {
        if(ses.flagged_threads[i] == eid) { found = i; break; }
      }
      if(flagged && found == ses.flagged_thread_count && ses.flagged_thread_count < ArrayCount(ses.flagged_threads))
      {
        ses.flagged_threads[ses.flagged_thread_count++] = eid;
      }
      else if(!flagged && found < ses.flagged_thread_count)
      {
        ses.flagged_threads[found] = ses.flagged_threads[--ses.flagged_thread_count];
      }
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"threadId\":%I64u,\"flagged\":%s", eid, flagged ? "true" : "false"), none);
    }
  }
  else if(str8_match(cmd, s("raddbg/setThreadFilter"), 0))
  {
    U64 bp_id = dj_u64(args, "breakpointId", 0);
    DAPD_BpSrc *bp = 0;
    for EachIndex(i, ses.bp_src_count)
    {
      if(ses.bp_srcs[i].id == bp_id) { bp = &ses.bp_srcs[i]; break; }
    }
    if(bp == 0)
    {
      dapd_dap_respond(arena, req, 0, none, s("unknown breakpointId"));
    }
    else
    {
      bp->thread_filter_count = 0;
      DJ_Node *arr = dj_get(args, "threadIds");
      if(arr && arr->kind == DJ_Kind_Arr)
      {
        for(DJ_Node *c = arr->first; c != 0 && bp->thread_filter_count < ArrayCount(bp->thread_filter); c = c->next)
        {
          if(c->kind == DJ_Kind_Num && c->num > 0)
          {
            bp->thread_filter[bp->thread_filter_count++] = (U64)c->num;
          }
        }
      }
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"breakpointId\":%I64u,\"verified\":true", bp->id), none);
    }
  }
  else if(str8_match(cmd, s("gotoTargets"), 0))
  {
    String8 path = dapd_normalize_path(arena, dj_str(dj_get(args, "source"), "path"));
    U64 line = dj_u64(args, "line", 0);
    D_Entity *thread = d_entity_from_handle(ses.selected_thread);
    D_Entity *process = d_entity_ancestor_from_kind(thread, D_EntityKind_Process);
    String8List items = {0};
    ses.goto_count = 0;
    if(process != &d_entity_nil && !d_ctrl_targets_running())
    {
      String8List candidates = d_possible_path_overrides_from_maps_path(arena, &ses.path_maps, path);
      D_EntityArray modules = d_entity_array_from_kind(D_EntityKind_Module);
      for(String8Node *cn = candidates.first; cn != 0 && ses.goto_count == 0; cn = cn->next)
      {
        D_LineList lines = d_lines_from_file_path_line_num(arena, cn->string, (S64)line, 1);
        for(D_LineNode *n = lines.first; n != 0 && ses.goto_count < ArrayCount(ses.goto_vaddrs); n = n->next)
        {
          for EachIndex(m, modules.count)
          {
            if(d_entity_ancestor_from_kind(modules.v[m], D_EntityKind_Process) == process && di_key_match(d_dbgi_key_from_module(modules.v[m]), n->v.dbgi_key))
            {
              ses.goto_vaddrs[ses.goto_count] = d_vaddr_from_voff(modules.v[m], n->v.voff_range.min);
              ses.goto_count += 1;
              str8_list_pushf(arena, &items, "%s{\"id\":%I64u,\"label\":\"line %I64u\",\"line\":%I64u}", items.node_count ? "," : "", ses.goto_count, (U64)n->v.pt.line, (U64)n->v.pt.line);
              break;
            }
          }
        }
      }
    }
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"targets\":[%S]", str8_list_join(arena, &items, 0)), none);
  }
  else if(str8_match(cmd, s("goto"), 0))
  {
    U64 target = dj_u64(args, "targetId", 0);
    D_Entity *thread = dapd_thread_from_id(dj_u64(args, "threadId", 0), ses.selected_thread);
    if(target == 0 || target > ses.goto_count || thread == &d_entity_nil || d_ctrl_targets_running())
    {
      dapd_dap_respond(arena, req, 0, none, s("invalid goto target"));
    }
    else
    {
      d_cmd(D_CmdKind_SetThreadIP, .thread = thread->handle, .vaddr = ses.goto_vaddrs[target-1]);
      dapd_reset_frames();
      ses.stop_gen += 1;
      dapd_dap_respond(arena, req, 1, none, none);
      dapd_dap_event(arena, "stopped", push_str8f(arena, "\"reason\":\"goto\",\"threadId\":%I64u,\"allThreadsStopped\":true", (U64)thread->id));
    }
  }
  else if(str8_match(cmd, s("readMemory"), 0))
  {
    D_Entity *process = dapd_any_process();
    U64 addr = dapd_parse_address(dj_str(args, "memoryReference")) + (U64)dj_s64(args, "offset", 0);
    U64 count = Min(dj_u64(args, "count", 0), MB(1));
    if(process == &d_entity_nil || d_ctrl_targets_running())
    {
      dapd_dap_respond(arena, req, 0, none, s("no stopped process"));
    }
    else
    {
      D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(addr, addr + count), 1, now_time_us()+2000000);
      U64 good = 0;
      while(good < slice.data.size && !(slice.byte_bad_flags[good/64] & (1ull<<(good%64)))) { good += 1; }
      if(good == 0 && count != 0)
      {
        dapd_dap_respond(arena, req, 0, none, s("memory is not readable"));
      }
      else
      {
        dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"address\":\"0x%I64x\",\"data\":\"%S\",\"unreadableBytes\":%I64u",
                                                   addr, dapd_base64_encode(arena, str8_prefix(slice.data, good)), count - good), none);
      }
    }
  }
  else if(str8_match(cmd, s("writeMemory"), 0))
  {
    D_Entity *process = dapd_any_process();
    U64 addr = dapd_parse_address(dj_str(args, "memoryReference")) + (U64)dj_s64(args, "offset", 0);
    String8 data = dapd_base64_decode(arena, dj_str(args, "data"));
    if(process == &d_entity_nil || d_ctrl_targets_running() || data.size == 0 || !d_process_write(process->handle, r1u64(addr, addr + data.size), data.str))
    {
      dapd_dap_respond(arena, req, 0, none, s("failed to write memory"));
    }
    else
    {
      dapd_invalidate_eval_cache();
      dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"bytesWritten\":%I64u", data.size), none);
      dapd_dap_event(arena, "memory", push_str8f(arena, "\"memoryReference\":\"0x%I64x\",\"offset\":0,\"count\":%I64u", addr, data.size));
    }
  }
  else if(str8_match(cmd, s("modules"), 0))
  {
    D_Entity *process = dapd_any_process();
    D_EntityArray modules = d_entity_array_from_kind(D_EntityKind_Module);
    U64 start_mod = dj_u64(args, "startModule", 0);
    U64 mod_count = dj_u64(args, "moduleCount", 0);
    U64 total = 0;
    U64 emitted = 0;
    String8List items = {0};
    for EachIndex(idx, modules.count)
    {
      D_Entity *m = modules.v[idx];
      if(d_entity_ancestor_from_kind(m, D_EntityKind_Process) != process) { continue; }
      U64 mod_idx = total++;
      if(mod_idx < start_mod) { continue; }
      if(mod_count != 0 && emitted >= mod_count) { continue; }
      B32 has_syms = dapd_vaddr_has_debug_info(process, m->vaddr_range.min);
      str8_list_pushf(arena, &items, "%s{%S}", emitted ? "," : "", dapd_module_json(arena, m, has_syms));
      emitted += 1;
    }
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"modules\":[%S],\"totalModules\":%I64u", str8_list_join(arena, &items, 0), total), none);
  }
  else if(str8_match(cmd, s("loadedSources"), 0))
  {
    D_Entity *process = dapd_any_process();
    D_EntityArray modules = d_entity_array_from_kind(D_EntityKind_Module);
    Access *access = access_open();
    U64 seen_cap = 4096;
    U64 *seen_hashes = push_array(arena, U64, seen_cap);
    String8List items = {0};
    for EachIndex(idx, modules.count)
    {
      D_Entity *m = modules.v[idx];
      if(d_entity_ancestor_from_kind(m, D_EntityKind_Process) != process) { continue; }
      RDI_Parsed *rdi = di_rdi_from_key(access, d_dbgi_key_from_module(m), 1, 0);
      if(rdi == &rdi_parsed_nil || rdi == &di_rdi_parsed_nil_waiting) { continue; }
      U64 sf_count = 0;
      RDI_SourceFile *sfs = rdi_table_from_name(rdi, SourceFiles, &sf_count);
      for(U64 i = 1; i < sf_count; i += 1)
      {
        U64 sz = 0;
        U8 *ptr = rdi_string_from_idx(rdi, sfs[i].normal_full_path_string_idx, &sz);
        if(sz == 0) { continue; }
        String8 path = dapd_map_src_to_dst(arena, dapd_normalize_path(arena, str8(ptr, sz)));
        U64 h = u64_hash_from_str8(path);
        if(h == 0) { h = 1; }
        U64 slot = h & (seen_cap - 1);
        B32 dup = 0;
        for(U64 p = 0; p < seen_cap; p += 1)
        {
          U64 idx_s = (slot + p) & (seen_cap - 1);
          if(seen_hashes[idx_s] == 0) { seen_hashes[idx_s] = h; break; }
          if(seen_hashes[idx_s] == h) { dup = 1; break; }
        }
        if(dup) { continue; }
        String8 name = str8_skip_last_slash(path);
        str8_list_pushf(arena, &items, "%s{\"name\":\"%S\",\"path\":\"%S\"}",
                        items.node_count ? "," : "",
                        dapd_json_escape(arena, name), dapd_json_escape(arena, path));
      }
    }
    access_close(access);
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"sources\":[%S]", str8_list_join(arena, &items, 0)), none);
  }
  else if(str8_match(cmd, s("source"), 0))
  {
    String8 req_path = dj_str(dj_get(args, "source"), "path");
    if(req_path.size == 0)
    {
      dapd_dap_respond(arena, req, 0, none, s("source.path is required"));
    }
    else
    {
      String8 path = dapd_normalize_path(arena, req_path);
      String8 data = data_from_file_path(arena, path);
      if(data.size == 0)
      {
        String8 mapped = dapd_map_src_to_dst(arena, path);
        if(!str8_match(mapped, path, 0)) { data = data_from_file_path(arena, mapped); }
      }
      if(data.size == 0 && !file_path_exists(path))
      {
        dapd_dap_respond(arena, req, 0, none, push_str8f(arena, "source file not found: %S", path));
      }
      else
      {
        dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"content\":\"%S\"", dapd_json_escape(arena, data)), none);
      }
    }
  }
  else if(str8_match(cmd, s("disassemble"), 0))
  {
    D_Entity *process = dapd_any_process();
    S64 inst_off = dj_s64(args, "instructionOffset", 0);
    U64 count = Min(dj_u64(args, "instructionCount", 0), 4096);
    U64 base = dapd_parse_address(dj_str(args, "memoryReference")) + (U64)dj_s64(args, "offset", 0);
    if(process == &d_entity_nil || d_ctrl_targets_running())
    {
      dapd_dap_respond(arena, req, 0, none, s("no stopped process"));
    }
    else
    {
      U64 back = inst_off < 0 ? (U64)(-inst_off) : 0;
      U64 fwd_skip = inst_off > 0 ? (U64)inst_off : 0;
      U64 win_min = base - Min(base, back * 15 + 15);
      U64 win_max = base + (count + fwd_skip + 1) * 15;
      D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(win_min, win_max), 1, now_time_us()+2000000);
      Arch arch = d_entity_from_handle(ses.selected_thread)->arch;
      // decode every instruction from a start address; the starts for the backward part are found by trying the 15 possible alignments
      U64 start = base;
      if(back != 0)
      {
        for(U64 shift = 0; shift < 15; shift += 1)
        {
          U64 a = win_min + shift;
          while(a < base)
          {
            DASM_Inst inst = dasm_inst_from_code(arena, arch, a, str8_skip(slice.data, a - win_min), DASM_Syntax_Intel);
            a += Max(inst.size, 1);
          }
          if(a == base) { start = win_min + shift; break; }
        }
      }
      U64 cap = back + fwd_skip + count + 16;
      U64 *addrs = push_array(arena, U64, cap);
      U32 *sizes = push_array(arena, U32, cap);
      String8 *texts = push_array(arena, String8, cap);
      U64 n = 0;
      U64 base_idx = 0;
      B32 cancelled = 0;
      for(U64 a = start; n < cap && a < win_max - 15;)
      {
        if((n & 63) == 0 && dapd_active_cancelled()) { cancelled = 1; break; }
        if(a == base) { base_idx = n; }
        U64 off = a - win_min;
        B32 bad = slice.byte_bad_flags != 0 && (slice.byte_bad_flags[off/64] & (1ull<<(off%64)));
        DASM_Inst inst = {0};
        if(!bad) { inst = dasm_inst_from_code(arena, arch, a, str8_skip(slice.data, off), DASM_Syntax_Intel); }
        addrs[n] = a;
        sizes[n] = Max(inst.size, 1);
        texts[n] = inst.size != 0 ? inst.string : s("??");
        a += sizes[n];
        n += 1;
        if(a > base && n > base_idx + fwd_skip + count) { break; }
      }
      // pick the requested window relative to the instruction at base; pad before the known start if needed
      S64 first = (S64)base_idx + inst_off;
      B32 resolve_syms = dj_bool(args, "resolveSymbols", 1);
      Access *sym_access = resolve_syms ? access_open() : 0;
      D_Entity *cached_mod = &d_entity_nil;
      RDI_Parsed *cached_rdi = &rdi_parsed_nil;
      String8List items = {0};
      for(U64 i = 0; i < count; i += 1)
      {
        S64 idx = first + (S64)i;
        if(idx < 0 || idx >= (S64)n)
        {
          str8_list_pushf(arena, &items, "%s{\"address\":\"0x%I64x\",\"instruction\":\"??\"}", items.node_count ? "," : "", base + (U64)(idx - (S64)base_idx));
          continue;
        }
        String8 file = {0};
        S64 line = 0;
        String8 loc = {0};
        if(dapd_line_from_vaddr(arena, process, addrs[idx], &file, &line))
        {
          loc = push_str8f(arena, ",\"location\":{\"name\":\"%S\",\"path\":\"%S\"},\"line\":%I64d", dapd_json_escape(arena, str8_skip_last_slash(file)), dapd_json_escape(arena, file), line);
        }
        String8 sym_json = {0};
        if(resolve_syms)
        {
          D_Entity *mod = d_module_from_process_vaddr(process, addrs[idx]);
          if(mod != cached_mod)
          {
            cached_mod = mod;
            cached_rdi = (mod != &d_entity_nil) ? di_rdi_from_key(sym_access, d_dbgi_key_from_module(mod), 1, 0) : &rdi_parsed_nil;
          }
          if(cached_rdi != &rdi_parsed_nil)
          {
            String8 sym = dapd_proc_symbol_from_voff(arena, cached_rdi, d_voff_from_vaddr(cached_mod, addrs[idx]));
            if(sym.size != 0)
            {
              sym_json = push_str8f(arena, ",\"symbol\":\"%S\"", dapd_json_escape(arena, sym));
            }
          }
        }
        String8List hex = {0};
        for(U32 b = 0; b < sizes[idx]; b += 1)
        {
          str8_list_pushf(arena, &hex, "%s%02x", b ? " " : "", slice.data.str[addrs[idx] - win_min + b]);
        }
        str8_list_pushf(arena, &items, "%s{\"address\":\"0x%I64x\",\"instructionBytes\":\"%S\",\"instruction\":\"%S\"%S%S}",
                        items.node_count ? "," : "", addrs[idx], str8_list_join(arena, &hex, 0), dapd_json_escape(arena, texts[idx]), sym_json, loc);
      }
      if(sym_access != 0) { access_close(sym_access); }
      if(cancelled)
      {
        dapd_dap_respond(arena, req, 0, none, s("cancelled"));
      }
      else
      {
        dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"instructions\":[%S]", str8_list_join(arena, &items, 0)), none);
      }
    }
  }
  else if(str8_match(cmd, s("restart"), 0))
  {
    if(!ses.have_target)
    {
      dapd_dap_respond(arena, req, 0, none, s("restart is only supported for launched targets"));
    }
    else
    {
      DJ_Node *rargs = dj_get(args, "arguments");
      if(rargs == 0 || rargs->kind != DJ_Kind_Obj) { rargs = args; }
      String8 prog = dj_str(rargs, "program");
      if(prog.size != 0) { ses.launch_exe = push_str8_copy(ses.arena, prog); }
      DJ_Node *arg_array = dj_get(rargs, "args");
      if(arg_array != 0 && arg_array->kind == DJ_Kind_Arr)
      {
        String8List arg_list = {0};
        for(DJ_Node *c = arg_array->first; c != 0; c = c->next)
        {
          str8_list_push(arena, &arg_list, dapd_quote_arg(arena, c->str));
        }
        ses.launch_args = push_str8_copy(ses.arena, str8_list_join(arena, &arg_list, &(StringJoin){.sep = s(" ")}));
      }
      if(dj_get(rargs, "cwd") != 0) { ses.launch_cwd = push_str8_copy(ses.arena, dj_str(rargs, "cwd")); }
      if(dj_get(rargs, "stopOnEntry") != 0) { ses.stop_on_entry = dj_bool(rargs, "stopOnEntry", 0); }
      for(U64 idx = 0; idx < ses.bp_src_count; idx += 1)
      {
        ses.bp_srcs[idx].hits = 0;
      }
      dapd_dap_respond(arena, req, 1, none, none);
      if(d_entity_array_from_kind(D_EntityKind_Process).count != 0)
      {
        ses.pending_restart = 1;
        d_cmd(D_CmdKind_KillAll);
      }
      else
      {
        dapd_bp_rebuild();
        dapd_launch(ses.launch_exe, ses.launch_args, ses.launch_cwd, ses.stop_on_entry);
      }
    }
  }
  else if(str8_match(cmd, s("disconnect"), 0) || str8_match(cmd, s("terminate"), 0))
  {
    if(ses.attach_pid != 0 && str8_match(cmd, s("disconnect"), 0) && !dj_bool(args, "terminateDebuggee", 0))
    {
      D_EntityArray procs = d_entity_array_from_kind(D_EntityKind_Process);
      for EachIndex(idx, procs.count)
      {
        d_cmd(D_CmdKind_Detach, .process = procs.v[idx]->handle);
      }
      // the detach is processed by the control thread; give it time before the host exits
      for(U64 spin = 0; spin < 300 && d_entity_array_from_kind(D_EntityKind_Process).count != 0; spin += 1)
      {
        Temp spin_scratch = scratch_begin(&arena, 1);
        d_tick(spin_scratch.arena, &ses.no_targets, &ses.bps, &ses.path_maps, ses.selected_thread, ses.exception_filters, ses.auto_download_symbols);
        scratch_end(spin_scratch);
        Sleep(10);
      }
    }
    else
    {
      d_cmd(D_CmdKind_KillAll);
    }
    dapd_dap_respond(arena, req, 1, none, none);
    quit = str8_match(cmd, s("disconnect"), 0);
  }
  else if(str8_match(cmd, s("raddbg/loadNatvis"), 0))
  {
    B32 has_prio_ov = 0;
    S32 prio_ov = nv_priority_parse(dj_str(args, "priorityOverride"), &has_prio_ov);
    String8List loaded = {0};
    String8List diags_json = {0};
    DJ_Node *paths = dj_get(args, "paths");
    if(paths != 0 && paths->kind == DJ_Kind_Arr)
    {
      for(DJ_Node *c = paths->first; c != 0; c = c->next)
      {
        if(c->kind == DJ_Kind_Str && c->str.size != 0)
        {
          dapd_load_natvis_path(arena, c->str, prio_ov, has_prio_ov, &loaded, &diags_json);
        }
      }
    }
    DJ_Node *inlines = dj_get(args, "inlineXml");
    if(inlines != 0 && inlines->kind == DJ_Kind_Arr)
    {
      for(DJ_Node *c = inlines->first; c != 0; c = c->next)
      {
        if(c->kind != DJ_Kind_Obj) { continue; }
        String8 id = dj_str(c, "id");
        String8 xml = dj_str(c, "xml");
        if(id.size == 0) { id = push_str8f(arena, "inline:%I64u", nv_next_source_id); }
        DX_DiagList diags = {0};
        NvSource *src = 0;
        nv_load_source(arena, id, str8_lit("inline"), xml, prio_ov, has_prio_ov, &diags, &src);
        dapd_emit_natvis_diags(arena, id, &diags, &diags_json);
        if(src != 0)
        {
          str8_list_pushf(arena, &loaded,
                          "%s{\"id\":\"%S\",\"source\":\"%S\",\"typeCount\":%I64u,\"hash\":\"%I64x\",\"diagnosticCount\":%I64u}",
                          loaded.node_count ? "," : "",
                          dapd_json_escape(arena, src->id), dapd_json_escape(arena, src->kind),
                          src->type_count, src->hash, src->diag_count);
        }
      }
    }
    dapd_dap_respond(arena, req, 1,
                     push_str8f(arena, "\"loaded\":[%S],\"diagnostics\":[%S]",
                                str8_list_join(arena, &loaded, 0), str8_list_join(arena, &diags_json, 0)),
                     none);
  }
  else if(str8_match(cmd, s("raddbg/unloadNatvis"), 0))
  {
    U64 removed = 0;
    DJ_Node *ids = dj_get(args, "ids");
    if(ids != 0 && ids->kind == DJ_Kind_Arr)
    {
      for(DJ_Node *c = ids->first; c != 0; c = c->next)
      {
        if(c->kind == DJ_Kind_Str && c->str.size != 0)
        {
          if(nv_unload_source(c->str) || nv_unload_source(dapd_normalize_path(arena, c->str)))
          {
            removed += 1;
          }
        }
      }
    }
    dapd_dap_respond(arena, req, 1, push_str8f(arena, "\"removedCount\":%I64u", removed), none);
  }
  else if(str8_match(cmd, s("raddbg/listVisualizers"), 0))
  {
    String8List nv_items = {0};
    for(U64 i = 0; i < nv_source_count; i += 1)
    {
      NvSource *src = &nv_sources[i];
      if(src->removed) { continue; }
      str8_list_pushf(arena, &nv_items,
                      "%s{\"id\":\"%S\",\"source\":\"%S\",\"typeCount\":%I64u,\"hash\":\"%I64x\",\"diagnosticCount\":%I64u,\"enabled\":%s}",
                      nv_items.node_count ? "," : "",
                      dapd_json_escape(arena, src->id), dapd_json_escape(arena, src->kind),
                      src->type_count, src->hash, src->diag_count, src->enabled ? "true" : "false");
    }
    String8List sf_items = {0};
    for(SF_Source *s = sf_state.first_source; s != 0; s = s->next)
    {
      if(s->is_jmc_default && !sf_state.jmc_enabled) { continue; }
      str8_list_pushf(arena, &sf_items,
                      "%s{\"id\":\"%S\",\"kind\":\"%S\",\"ruleCount\":%I64u}",
                      sf_items.node_count ? "," : "",
                      dapd_json_escape(arena, s->id), dapd_json_escape(arena, s->kind), s->rule_count);
    }
    dapd_dap_respond(arena, req, 1,
                     push_str8f(arena, "\"natvis\":[%S],\"stepFilters\":[%S]",
                                str8_list_join(arena, &nv_items, 0), str8_list_join(arena, &sf_items, 0)),
                     none);
  }
  else if(str8_match(cmd, s("raddbg/listViewers"), 0))
  {
    U64 frame_id = dj_u64(args, "frameId", 0);
    String8 expr = dj_str(args, "expression");
    U64 var_ref = dj_u64(args, "variablesReference", 0);
    if(expr.size == 0 && var_ref >= DAPD_VAR_REF_BASE && var_ref < DAPD_VAR_REF_BASE + ses.var_count)
    {
      expr = ses.var_table[var_ref - DAPD_VAR_REF_BASE].expr;
      if(frame_id == 0) { frame_id = ses.var_table[var_ref - DAPD_VAR_REF_BASE].frame_id; }
    }
    U64 frame_idx = 0;
    D_Entity *thread = dapd_thread_from_frame_id(frame_id, &frame_idx);
    if(thread == &d_entity_nil) { thread = d_entity_from_handle(ses.selected_thread); }
    String8 json = {0};
    char *error = "invalid frameId";
    if(expr.size == 0) { error = "expression or variablesReference is required"; }
    else if(thread != &d_entity_nil && dapd_list_viewers_json(arena, thread, frame_idx, expr, &json, &error))
    {
      dapd_dap_respond(arena, req, 1, json, none);
    }
    else
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
  }
  else if(str8_match(cmd, s("raddbg/visualize"), 0))
  {
    U64 frame_id = dj_u64(args, "frameId", 0);
    String8 expr = dj_str(args, "expression");
    String8 viewer = dj_str(args, "viewer");
    DJ_Node *params = dj_get(args, "params");
    U64 frame_idx = 0;
    D_Entity *thread = dapd_thread_from_frame_id(frame_id, &frame_idx);
    if(thread == &d_entity_nil) { thread = d_entity_from_handle(ses.selected_thread); }
    String8 json = {0};
    char *error = "invalid frameId";
    if(expr.size == 0 || viewer.size == 0) { error = "expression and viewer are required"; }
    else if(thread != &d_entity_nil && dapd_visualize_json(arena, thread, frame_idx, expr, viewer, params, &json, &error))
    {
      dapd_dap_respond(arena, req, 1, json, none);
    }
    else
    {
      dapd_dap_respond(arena, req, 0, none, str8_cstring(error));
    }
  }
  else if(str8_match(cmd, s("raddbg/perfStats"), 0))
  {
    U64 host_bytes = arena_pos(ses.arena) + arena_pos(ses.var_arena);
    dapd_dap_respond(arena, req, 1,
                     push_str8f(arena,
                                "\"lastStopMs\":%.3f,\"lastStepMs\":%.3f,\"lastUnwindMs\":%.3f,\"lastNatvisEvalMs\":%.3f,\"natvisCacheHitRate\":%.3f,\"loadedModules\":%I64u,\"loadedRdiCount\":%I64u,\"pendingPdbConversions\":%I64u,\"hostArenaBytes\":%I64u",
                                ses.perf.last_stop_ms, ses.perf.last_step_ms, ses.perf.last_unwind_ms, ses.perf.last_natvis_eval_ms,
                                nv_cache_hit_rate(), ses.perf.loaded_modules, ses.perf.loaded_rdi_count, ses.perf.pending_pdb_conversions, host_bytes),
                     none);
  }
  else
  {
    dapd_dap_respond(arena, req, 0, none, push_str8f(arena, "unsupported request: %S", cmd));
  }
  ses.active_req_seq = 0;
  return quit;
}

////////////////////////////////
//~ Line Commands

// returns 1 when the host should exit
internal B32
dapd_handle_line(Arena *arena, String8 line)
{
  String8List parts = str8_split_by_string_chars(arena, line, s(" "), 0);
  String8 cmd = parts.first->string;
  String8 rest = str8_skip_chop_whitespace(str8_skip(line, cmd.size));
  D_Handle selected_thread = ses.selected_thread;
  B32 quit = 0;
  
  if(str8_match(cmd, s("launch"), 0) || str8_match(cmd, s("launch_stop"), 0))
  {
    // launch <exe> [args]
    U64 split = str8_find_needle(rest, 0, s(" "), 0);
    dapd_launch(str8_prefix(rest, split), str8_skip(rest, split), s(""), str8_match(cmd, s("launch_stop"), 0));
  }
  else if(str8_match(cmd, s("break"), 0))
  {
    // break <file>:<line>
    U64 colon = rest.size;
    for(U64 i = rest.size; i > 0; i -= 1)
    {
      if(rest.str[i-1] == ':') { colon = i-1; break; }
    }
    U64 line_num = 0;
    try_u64_from_str8_c_rules(str8_skip(rest, colon+1), &line_num);
    U64 id = dapd_bp_add(str8_prefix(rest, colon), line_num, s(""));
    dapd_bp_rebuild();
    dapd_emit("{\"event\":\"breakpoint_set\",\"id\":%I64u}", id);
  }
  else if(str8_match(cmd, s("breakfn"), 0))
  {
    // breakfn <symbol or address expression>
    U64 id = dapd_bp_add(s(""), 0, rest);
    dapd_bp_rebuild();
    dapd_emit("{\"event\":\"breakpoint_set\",\"id\":%I64u}", id);
  }
  else if(str8_match(cmd, s("clear_breaks"), 0))
  {
    ses.bp_src_count = 0;
    dapd_bp_rebuild();
    dapd_emit("{\"event\":\"breakpoints_cleared\"}");
  }
  else if(str8_match(cmd, s("continue"), 0))
  {
    dapd_reset_frames();
    d_cmd(D_CmdKind_Continue, .thread = selected_thread);
  }
  else if(str8_match(cmd, s("next"), 0))
  {
    dapd_reset_frames();
    d_cmd(D_CmdKind_StepOverLine, .thread = selected_thread);
  }
  else if(str8_match(cmd, s("step"), 0))
  {
    dapd_reset_frames();
    d_cmd(D_CmdKind_StepIntoLine, .thread = selected_thread);
  }
  else if(str8_match(cmd, s("out"), 0))
  {
    dapd_reset_frames();
    d_cmd(D_CmdKind_StepOut, .thread = selected_thread);
  }
  else if(str8_match(cmd, s("halt"), 0))
  {
    d_cmd(D_CmdKind_Halt);
  }
  else if(str8_match(cmd, s("kill"), 0))
  {
    d_cmd(D_CmdKind_KillAll);
  }
  else if(str8_match(cmd, s("quit"), 0))
  {
    d_cmd(D_CmdKind_KillAll);
    quit = 1;
  }
  else if(str8_match(cmd, s("threads"), 0))
  {
    dapd_cmd_threads(arena, selected_thread);
  }
  else if(str8_match(cmd, s("stack"), 0) || str8_match(cmd, s("locals"), 0) || str8_match(cmd, s("eval"), 0))
  {
    // stack [thread] | locals [frame [thread]] | eval <frame> <expr>
    U64 nums[2] = {0, 0};
    String8Node *arg = parts.first->next;
    B32 is_stack = str8_match(cmd, s("stack"), 0);
    B32 is_eval = str8_match(cmd, s("eval"), 0);
    String8 expr = {0};
    if(is_eval)
    {
      try_u64_from_str8_c_rules(arg != 0 ? arg->string : s(""), &nums[0]);
      U64 expr_start = (arg != 0) ? (U64)(arg->string.str - line.str) + arg->string.size : line.size;
      expr = str8_skip_chop_whitespace(str8_skip(line, expr_start));
    }
    else
    {
      for(U64 i = is_stack ? 1 : 0; i < 2 && arg != 0; i += 1, arg = arg->next)
      {
        try_u64_from_str8_c_rules(arg->string, &nums[i]);
      }
    }
    if(is_stack)
    {
      dapd_cmd_stack(arena, dapd_thread_from_id(nums[1], selected_thread));
    }
    else if(is_eval)
    {
      dapd_cmd_eval(arena, dapd_thread_from_id(0, selected_thread), nums[0], expr);
    }
    else
    {
      dapd_cmd_locals(arena, dapd_thread_from_id(nums[1], selected_thread), nums[0]);
    }
  }
  else
  {
    dapd_emit("{\"event\":\"error\",\"message\":\"unknown command\",\"line\":\"%S\"}", dapd_json_escape(arena, line));
  }
  return quit;
}

////////////////////////////////
//~ Engine Events

internal void
dapd_end_all_rdi_progress(Arena *arena)
{
  for EachIndex(i, ses.rdi_progress_count)
  {
    if(ses.rdi_progress[i].active)
    {
      ses.rdi_progress[i].active = 0;
      if(dapd.dap_mode && ses.client_supports_progress)
      {
        dapd_dap_event(arena, "progressEnd", push_str8f(arena, "\"progressId\":\"rdi-%I64u\"", ses.rdi_progress[i].entity_id));
      }
    }
  }
  ses.rdi_progress_count = 0;
  ses.perf.pending_pdb_conversions = 0;
}

internal void
dapd_update_rdi_progress(Arena *arena)
{
  Access *dbgi_access = access_open();
  D_EntityArray modules = d_entity_array_from_kind(D_EntityKind_Module);
  U64 now_us = dapd_now_us();
  B32 seen[ArrayCount(ses.rdi_progress)] = {0};
  U64 loaded_rdi = 0;
  U64 pending_pdb = 0;
  for EachIndex(idx, modules.count)
  {
    D_Entity *module = modules.v[idx];
    DI_Key key = d_dbgi_key_from_module(module);
    RDI_Parsed *rdi = di_rdi_from_key(dbgi_access, key, 1, 0);
    dapd_scan_module_natvis(arena, module);
    U64 eid = module->handle.entity_id;
    B32 waiting = (rdi == &di_rdi_parsed_nil_waiting);
    if(waiting)
    {
      pending_pdb += 1;
    }
    else if(rdi != &rdi_parsed_nil)
    {
      loaded_rdi += 1;
    }
    else if(ses.symbol_paths.node_count != 0)
    {
      D_Entity *dbg_path = d_entity_child_from_kind(module, D_EntityKind_DebugInfoPath);
      if(dbg_path != &d_entity_nil)
      {
        D_ModuleInfo *info = d_info_from_module(dbgi_access, module->handle);
        String8 pdb_name = (info != 0 && info->dbg_name.size != 0)
          ? str8_skip_last_slash(info->dbg_name)
          : push_str8f(arena, "%S.pdb", str8_chop_last_dot(str8_skip_last_slash(module->string)));
        for(String8Node *sn = ses.symbol_paths.first; sn != 0; sn = sn->next)
        {
          String8 cand = push_str8f(arena, "%S/%S", sn->string, pdb_name);
          if(file_path_exists(cand) &&
             !str8_match(dbg_path->string, cand, StringMatchFlag_CaseInsensitive|StringMatchFlag_SlashInsensitive))
          {
            d_cmd(D_CmdKind_SetEntityName, .entity = dbg_path->handle, .string = cand);
            break;
          }
        }
      }
    }
    U64 slot = ses.rdi_progress_count;
    for EachIndex(i, ses.rdi_progress_count)
    {
      if(ses.rdi_progress[i].entity_id == eid) { slot = i; break; }
    }
    if(slot == ses.rdi_progress_count && ses.rdi_progress_count < ArrayCount(ses.rdi_progress))
    {
      ses.rdi_progress[slot].entity_id = eid;
      ses.rdi_progress[slot].start_us = 0;
      ses.rdi_progress[slot].active = 0;
      ses.rdi_progress[slot].sym_reported = 0;
      ses.rdi_progress[slot].timed_out = 0;
      ses.rdi_progress_count += 1;
    }
    if(slot < ses.rdi_progress_count)
    {
      seen[slot] = 1;
    }
    if(waiting)
    {
      if(slot < ses.rdi_progress_count && !ses.rdi_progress[slot].active && !ses.rdi_progress[slot].timed_out)
      {
        ses.rdi_progress[slot].active = 1;
        ses.rdi_progress[slot].start_us = now_us;
        if(dapd.dap_mode && ses.client_supports_progress)
        {
          String8 name = str8_skip_last_slash(dapd_normalize_path(arena, module->string));
          dapd_dap_event(arena, "progressStart",
                         push_str8f(arena, "\"progressId\":\"rdi-%I64u\",\"title\":\"Loading symbols\",\"message\":\"%S\",\"cancellable\":false",
                                    eid, dapd_json_escape(arena, name)));
        }
      }
      else if(slot < ses.rdi_progress_count && ses.rdi_progress[slot].active &&
              now_us >= ses.rdi_progress[slot].start_us &&
              (now_us - ses.rdi_progress[slot].start_us) >= 30000000ull)
      {
        ses.rdi_progress[slot].active = 0;
        ses.rdi_progress[slot].timed_out = 1;
        if(dapd.dap_mode && ses.client_supports_progress)
        {
          dapd_dap_event(arena, "progressEnd",
                         push_str8f(arena, "\"progressId\":\"rdi-%I64u\",\"message\":\"Timed out\"", eid));
        }
      }
    }
    else
    {
      if(slot < ses.rdi_progress_count && ses.rdi_progress[slot].active)
      {
        ses.rdi_progress[slot].active = 0;
        if(dapd.dap_mode && ses.client_supports_progress)
        {
          dapd_dap_event(arena, "progressEnd",
                         push_str8f(arena, "\"progressId\":\"rdi-%I64u\",\"message\":\"%s\"",
                                    eid, (rdi != &rdi_parsed_nil) ? "Symbols loaded" : "No symbols"));
        }
      }
      if(rdi != &rdi_parsed_nil && slot < ses.rdi_progress_count && !ses.rdi_progress[slot].sym_reported)
      {
        ses.rdi_progress[slot].sym_reported = 1;
        if(dapd.dap_mode)
        {
          dapd_dap_event(arena, "module", push_str8f(arena, "\"reason\":\"changed\",\"module\":{%S}", dapd_module_json(arena, module, 1)));
        }
      }
    }
  }
  for EachIndex(i, ses.rdi_progress_count)
  {
    if(ses.rdi_progress[i].active && !seen[i])
    {
      ses.rdi_progress[i].active = 0;
      if(dapd.dap_mode && ses.client_supports_progress)
      {
        dapd_dap_event(arena, "progressEnd",
                       push_str8f(arena, "\"progressId\":\"rdi-%I64u\",\"message\":\"Module unloaded\"",
                                  ses.rdi_progress[i].entity_id));
      }
    }
  }
  access_close(dbgi_access);
  ses.perf.loaded_modules = modules.count;
  ses.perf.loaded_rdi_count = loaded_rdi;
  ses.perf.pending_pdb_conversions = pending_pdb;
  if(loaded_rdi != 0)
  {
    dapd_bp_reverify(arena);
  }
}

internal void
dapd_wait_module_rdi(D_Entity *process, U64 rip)
{
  if(process == &d_entity_nil || rip == 0) { return; }
  D_Entity *mod = d_module_from_process_vaddr(process, rip);
  if(mod == &d_entity_nil) { return; }
  DI_Key key = d_dbgi_key_from_module(mod);
  Access *acc = access_open();
  RDI_Parsed *rdi = di_rdi_from_key(acc, key, 1, 0);
  if(rdi == &di_rdi_parsed_nil_waiting)
  {
    di_rdi_from_key(acc, key, 1, now_time_us() + 2000000);
  }
  access_close(acc);
}

internal B32
dapd_is_jump_thunk(Arena *arena, D_Entity *process, D_Entity *thread, U64 rip)
{
  B32 is_thunk = 0;
  if(process != &d_entity_nil && thread != &d_entity_nil && rip != 0)
  {
    D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, process->handle, r1u64(rip, rip + 32), 1, now_time_us() + 2000000);
    if(slice.data.size > 0 && !slice.any_byte_bad)
    {
      U64 off = 0;
      for(U32 i = 0; i < 3 && off < slice.data.size; i += 1)
      {
        DASM_Inst inst = dasm_inst_from_code(arena, thread->arch, rip + off, str8_skip(slice.data, off), DASM_Syntax_Intel);
        if(inst.size == 0) { break; }
        if(inst.flags & DASM_InstFlag_UnconditionalJump)
        {
          is_thunk = 1;
          break;
        }
        if(inst.flags & (DASM_InstFlag_Call|DASM_InstFlag_Return|DASM_InstFlag_Branch|DASM_InstFlag_ChangesStackPointer))
        {
          break;
        }
        off += inst.size;
      }
    }
  }
  return is_thunk;
}

internal void
dapd_report_events(Arena *arena, D_EventList events, B32 soft_halt_issued)
{
  for(D_EventNode *en = events.first; en != 0; en = en->next)
  {
    D_Event *ev = &en->v;
    dapd_log("##", push_str8f(arena, "event kind=%S cause=%u rip=0x%I64x", d_string_from_event_kind(ev->kind), (U32)ev->cause, ev->rip_vaddr));
    switch(ev->kind)
    {
      default:
      {
        dapd_emit("{\"event\":\"%S\",\"id\":%u}", d_string_from_event_kind(ev->kind), ev->entity_id);
      }break;
      case D_EventKind_NewModule:
      case D_EventKind_EndModule:
      {
        if(dapd.dap_mode)
        {
          D_Entity *m = d_entity_from_handle(ev->entity);
          if(ev->kind == D_EventKind_NewModule && m != &d_entity_nil)
          {
            dapd_dap_event(arena, "module", push_str8f(arena, "\"reason\":\"new\",\"module\":{%S}", dapd_module_json(arena, m, 0)));
          }
          else
          {
            String8 path = dapd_normalize_path(arena, ev->string);
            String8 name = str8_skip_last_slash(path);
            dapd_dap_event(arena, "module",
                           push_str8f(arena, "\"reason\":\"removed\",\"module\":{\"id\":%I64u,\"name\":\"%S\"}",
                                      ev->entity.entity_id, dapd_json_escape(arena, name)));
          }
        }
        else
        {
          dapd_emit("{\"event\":\"%S\",\"id\":%u}", d_string_from_event_kind(ev->kind), ev->entity_id);
        }
      }break;
      case D_EventKind_NewThread:
      case D_EventKind_EndThread:
      {
        if(dapd.dap_mode)
        {
          U64 tid = ev->entity_id;
          if(tid == 0)
          {
            D_Entity *t = d_entity_from_handle(ev->entity);
            if(t != &d_entity_nil) { tid = t->id; }
          }
          dapd_dap_event(arena, "thread", push_str8f(arena, "\"reason\":\"%s\",\"threadId\":%I64u", ev->kind == D_EventKind_NewThread ? "started" : "exited", tid));
        }
        else
        {
          dapd_emit("{\"event\":\"%S\",\"id\":%u}", d_string_from_event_kind(ev->kind), ev->entity_id);
        }
      }break;
      case D_EventKind_Error:
      {
        if(dapd.dap_mode)
        {
          dapd_emit_output(arena, "stderr", push_str8f(arena, "%S\n", ev->string));
        }
        else
        {
          dapd_emit("{\"event\":\"error\",\"message\":\"%S\"}", dapd_json_escape(arena, ev->string));
        }
      }break;
      case D_EventKind_DebugString:
      {
        dapd_emit_output(arena, "console", ev->string);
      }break;
      case D_EventKind_EndProc:
      {
        dapd_drain_output_eof(arena);
        dapd_pipe_stop(&ses.out_pipe);
        dapd_pipe_stop(&ses.err_pipe);
        dapd_end_all_rdi_progress(arena);
        dapd_reset_frames();
        if(ses.pending_restart)
        {
          ses.pending_restart = 0;
          ses.bps_dirty = 0;
          dapd_bp_rebuild();
          dapd_launch(ses.launch_exe, ses.launch_args, ses.launch_cwd, ses.stop_on_entry);
        }
        else if(dapd.dap_mode)
        {
          dapd_dap_event(arena, "exited", push_str8f(arena, "\"exitCode\":%I64u", (U64)(S32)ev->u64_code));
          dapd_dap_event(arena, "terminated", s(""));
        }
        else
        {
          dapd_emit("{\"event\":\"exited\",\"code\":%I64d}", (S64)(S32)ev->u64_code);
        }
      }break;
      case D_EventKind_Stopped:
      {
        if(ev->cause == D_EventCause_InterruptedByHalt && soft_halt_issued)
        {
          // internal SoftHaltRefresh (e.g. setBreakpoints while running); target resumes immediately
          break;
        }
        U64 stop_begin_us = dapd_now_us();
        D_Entity *stop_thread = d_entity_from_handle(ev->entity);
        if(stop_thread->kind != D_EntityKind_Thread && ev->cause == D_EventCause_InterruptedByHalt)
        {
          // a halt is not tied to a thread; report the selected one, or the first
          stop_thread = d_entity_from_handle(ses.selected_thread);
          if(stop_thread->kind != D_EntityKind_Thread)
          {
            stop_thread = &d_entity_nil;
            D_EntityArray all_threads = d_entity_array_from_kind(D_EntityKind_Thread);
            if(all_threads.count != 0) { stop_thread = all_threads.v[0]; }
          }
        }
        D_Entity *process = d_entity_ancestor_from_kind(stop_thread, D_EntityKind_Process);
        dapd_reset_frames();
        if(ses.attach_pid != 0 && !ses.attach_resumed && stop_thread == &d_entity_nil)
        {
          // attaching halts the process; resume it so the session behaves like a launch
          ses.attach_resumed = 1;
          d_cmd(D_CmdKind_Continue);
          break;
        }
        dapd_bp_reverify(arena);
        if(ses.bps_dirty)
        {
          ses.bps_dirty = 0;
          dapd_bp_rebuild();
        }
        if(ev->cause == D_EventCause_UserBreakpoint && process != &d_entity_nil)
        {
          String8 hit_file = {0};
          S64 hit_line = 0;
          dapd_line_from_vaddr(arena, process, ev->rip_vaddr, &hit_file, &hit_line);
          if(dapd_hit_should_skip(arena, stop_thread, ev->u64_code, hit_file, (U64)hit_line))
          {
            d_cmd(D_CmdKind_Continue, .thread = ev->entity);
            break;
          }
        }
        if(dapd.dap_mode && process != &d_entity_nil)
        {
          dapd_wait_module_rdi(process, ev->rip_vaddr);
        }
        if(dapd.dap_mode && ev->cause == D_EventCause_Finished && ses.auto_out_budget > 0 && process != &d_entity_nil)
        {
          String8 step_file = {0};
          S64 step_line = 0;
          B32 has_line = dapd_line_from_vaddr(arena, process, ev->rip_vaddr, &step_file, &step_line);
          if(!has_line && ses.last_step_kind == D_CmdKind_StepIntoLine &&
             dapd_is_jump_thunk(arena, process, stop_thread, ev->rip_vaddr))
          {
            // follow jump thunks (ILT / DLL import / vtable adjustor) straight into the real callee
            ses.auto_out_budget -= 1;
            d_cmd(D_CmdKind_StepIntoInst, .thread = ev->entity);
            break;
          }
          B32 skip = !has_line && ses.last_stop_no_line;
          ses.last_stop_no_line = !has_line;
          if(!skip && ses.last_step_kind == D_CmdKind_StepIntoLine && sf_state.rule_count != 0)
          {
            Access *acc = access_open();
            D_Entity *mod = d_module_from_process_vaddr(process, ev->rip_vaddr);
            U64 voff = d_voff_from_vaddr(mod, ev->rip_vaddr);
            RDI_Parsed *rdi = di_rdi_from_key(acc, d_dbgi_key_from_module(mod), 1, 0);
            String8 proc_name = dapd_proc_name_from_voff(arena, rdi, voff);
            String8 mod_name = str8_skip_last_slash(mod->string);
            skip = sf_should_skip(proc_name, mod_name, step_file);
            access_close(acc);
          }
          if(skip)
          {
            // stepping through filtered or symbol-less code would trap inside non-user frames
            ses.auto_out_budget -= 1;
            d_cmd(D_CmdKind_StepOut, .thread = ev->entity);
            break;
          }
        }
        else
        {
          ses.last_stop_no_line = 0;
        }
        if(!dapd.dap_mode)
        {
          ses.selected_thread = ev->entity;
          String8 file = {0};
          S64 line_num = 0;
          B32 has_line = (process != &d_entity_nil && dapd_line_from_vaddr(arena, process, ev->rip_vaddr, &file, &line_num));
          dapd_emit("{\"event\":\"stopped\",\"cause\":%u,\"thread\":%I64u,\"rip\":\"0x%I64x\",\"file\":\"%S\",\"line\":%I64d,\"has_line\":%s}",
                    (U32)ev->cause, (U64)ev->entity.entity_id, ev->rip_vaddr, dapd_json_escape(arena, file), line_num, has_line ? "true" : "false");
          break;
        }
        if(stop_thread == &d_entity_nil || process == &d_entity_nil)
        {
          dapd_single_thread_thaw_siblings();
          break;
        }
        dapd_single_thread_thaw_siblings();
        if(ev->cause == D_EventCause_Finished && ses.pending_ret.pending)
        {
          dapd_finish_pending_return(arena, stop_thread);
        }
        ses.selected_thread = stop_thread->handle;
        char *reason = "step";
        String8 text = {0};
        switch(ev->cause)
        {
          default:{}break;
          case D_EventCause_EntryPoint:     {reason = "entry";}break;
          case D_EventCause_UserBreakpoint:
          {
            reason = "breakpoint";
            for EachIndex(bp_idx, ses.bp_src_count)
            {
              if(ses.bp_srcs[bp_idx].id == ev->u64_code && ses.bp_srcs[bp_idx].data_flags != 0) { reason = "data breakpoint"; }
            }
          }break;
          case D_EventCause_InterruptedByHalt:{reason = "pause";}break;
          case D_EventCause_Error:
          case D_EventCause_InterruptedByTrap:
          case D_EventCause_InterruptedByException:
          {
            U32 code = ev->exception_code;
            B32 known = 0;
            for(U64 k = 1; k < D_ExceptionCodeKind_COUNT; k += 1)
            {
              if(d_exception_code_kind_code_table[k] == code) { known = 1; break; }
            }
            if(ev->cause == D_EventCause_InterruptedByException && !known && !ses.exception_allow_unknown)
            {
              B32 matched = 0;
              for EachIndex(ci, ses.exception_custom_count)
              {
                if(ses.exception_custom_codes[ci] == code) { matched = 1; break; }
              }
              if(!matched)
              {
                d_cmd(D_CmdKind_Continue, .thread = ev->entity);
                goto skip_stop_emit;
              }
            }
            reason = "exception";
            String8 name = dapd_exc_display_name(code);
            text = name.size ? push_str8f(arena, "%S (0x%x)", name, code) : push_str8f(arena, "exception 0x%x", code);
            ses.last_exc.valid = 1;
            ses.last_exc.thread_id = stop_thread->id;
            ses.last_exc.code = code;
            ses.last_exc.kind = ev->exception_kind;
            ses.last_exc.rip = ev->rip_vaddr;
            ses.last_exc.fault_vaddr = ev->vaddr_rng.min;
          }break;
        }
        U64 stop_done_us = dapd_now_us();
        ses.perf.last_stop_ms = (F64)(stop_done_us - stop_begin_us) / 1000.0;
        if(ses.perf.step_pending)
        {
          ses.perf.last_step_ms = (F64)(stop_done_us - ses.perf.step_issue_us) / 1000.0;
          ses.perf.step_pending = 0;
        }
        ses.stop_gen += 1;
        dapd_dap_event(arena, "stopped",
                       push_str8f(arena, "\"reason\":\"%s\",\"threadId\":%I64u,\"allThreadsStopped\":true,\"text\":\"%S\"",
                                  reason, (U64)stop_thread->id, dapd_json_escape(arena, text)));
        skip_stop_emit:;
      }break;
    }
  }
}

////////////////////////////////
//~ Wakeup Hook

internal D_WAKEUP_FUNCTION_DEF(dapd_wakeup_hook)
{
}

////////////////////////////////
//~ Entry Point

internal void
entry_point(CmdLine *cmd_line)
{
  Temp scratch = scratch_begin(0, 0);
  
  //- dap: debug info conversion is done by re-launching this exe in binary utility mode
  if(cmd_line_has_flag(cmd_line, s("bin")))
  {
    rb_entry_point(cmd_line);
    di_signal_completion();
    scratch_end(scratch);
    return;
  }
  
  g_logs_folder = cmd_line_string(cmd_line, s("logs"));
  if(g_logs_folder.size == 0)
  {
    String8 base = get_process_info()->user_program_logs_data_path;
    g_logs_folder = push_str8f(scratch.arena, "%S/raddbg-dap/logs", base);
  }
  make_directory(g_logs_folder);
  
  //- dap: the protocol owns stdin/stdout; keep debuggees and converter children away from them
  dapd.in = GetStdHandle(STD_INPUT_HANDLE);
  dapd.out = GetStdHandle(STD_OUTPUT_HANDLE);
  SetHandleInformation(dapd.in, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(dapd.out, HANDLE_FLAG_INHERIT, 0);
  dapd.dap_mode = !cmd_line_has_flag(cmd_line, s("line"));
  {
    String8 log_path = cmd_line_string(cmd_line, s("log"));
    if(log_path.size != 0)
    {
      SetEnvironmentVariableA("RADDBG_DAPD_LOG", (char *)push_str8_copy(scratch.arena, log_path).str);
    }
  }
  
  //- dap: layer init
  dmn_init();
  d_init();
  d_set_wakeup_hook(dapd_wakeup_hook);
  
  //- dap: start stdin reader
  dapd.arena = arena_alloc();
  dapd.mutex = mutex_alloc();
  dapd_wake = CreateEventA(0, 0, 0, 0);
  thread_launch(dapd_stdin_thread, 0);
  
  //- dap: session state
  ses.arena = arena_alloc();
  ses.var_arena = arena_alloc();
  ses.next_bp_id = 1;
  
  dapd_emit("{\"event\":\"ready\"}");
  
  // default timer granularity is ~15ms, which would floor every request round trip
  timeBeginPeriod(1);
  
  //- dap: main loop
  for(B32 quit = 0; !quit;)
  {
    Temp tick_scratch = scratch_begin(0, 0);
    
    //- dap: take pending input
    String8List lines = {0};
    B32 stdin_closed = 0;
    MutexScope(dapd.mutex)
    {
      for(String8Node *n = dapd.lines.first; n != 0; n = n->next)
      {
        str8_list_push(tick_scratch.arena, &lines, push_str8_copy(tick_scratch.arena, n->string));
      }
      MemoryZeroStruct(&dapd.lines);
      arena_clear(dapd.arena);
      stdin_closed = dapd.stdin_closed;
    }
    
    //- dap: poll Natvis hot reload before handling commands
    dapd_poll_natvis_hot_reload(tick_scratch.arena);

    //- dap: handle commands
    for(String8Node *n = lines.first; n != 0 && !quit; n = n->next)
    {
      if(dapd.dap_mode)
      {
        U64 begin_us = dapd_now_us();
        quit = dapd_handle_dap(tick_scratch.arena, n->string);
        dapd_log("##", push_str8f(tick_scratch.arena, "handled in %I64u us", dapd_now_us() - begin_us));
      }
      else
      {
        String8 line = str8_skip_chop_whitespace(n->string);
        if(line.size != 0)
        {
          quit = dapd_handle_line(tick_scratch.arena, line);
        }
      }
    }
    if(stdin_closed && lines.node_count == 0)
    {
      d_cmd(D_CmdKind_KillAll);
      quit = 1;
    }
    
    //- dap: keep debug info of every loaded module resident; the ctrl thread
    // resolves breakpoints with non-blocking lookups that fail otherwise
    U64 tick_begin_us = dapd_now_us();
    dapd_update_rdi_progress(tick_scratch.arena);
    
    //- dap: tick engine
    B32 soft_halt_issued = d_user_state->ctrl_soft_halt_issued;
    D_EventList events = d_tick(tick_scratch.arena, &ses.no_targets, &ses.bps, &ses.path_maps, ses.selected_thread, ses.exception_filters, ses.auto_download_symbols);
    
    //- dap: forward debuggee output, then engine events
    if(ses.launched)
    {
      dapd_drain_output(tick_scratch.arena);
    }
    U64 engine_done_us = dapd_now_us();
    dapd_report_events(tick_scratch.arena, events, soft_halt_issued);
    if(events.count != 0)
    {
      dapd_log("##", push_str8f(tick_scratch.arena, "tick engine %I64u us, report %I64u us, %I64u events", engine_done_us - tick_begin_us, dapd_now_us() - engine_done_us, (U64)events.count));
    }
    
    scratch_end(tick_scratch);
    if(!quit)
    {
      // a new request wakes the loop at once; while the debuggee runs (or is
      // starting / stepping) the engine still has to be polled, otherwise idle cheaply
      B32 busy = !ses.launched || d_ctrl_targets_running() || ses.perf.step_pending;
      WaitForSingleObject(dapd_wake, busy ? 1 : 20);
    }
  }
  
  dapd_emit("{\"event\":\"exit\"}");
  dapd_pipe_stop(&ses.out_pipe);
  dapd_pipe_stop(&ses.err_pipe);
  if(ses.in_path[0] != 0) { DeleteFileA(ses.in_path); }
  scratch_end(scratch);
}
