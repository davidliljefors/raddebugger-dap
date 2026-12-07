// Extracts natvis files embedded in a PDB (link.exe /NATVIS stores them as named streams).
// Only the MSF directory and the info stream are read, plus the matching streams, so this
// stays cheap on multi-gigabyte PDBs.

#ifndef DAPD_PDB_H
#define DAPD_PDB_H

internal B32
dp_read_at(HANDLE file, U64 offset, void *dst, U64 size)
{
  U8 *out = (U8 *)dst;
  while(size != 0)
  {
    LARGE_INTEGER pos;
    pos.QuadPart = (LONGLONG)offset;
    DWORD chunk = (DWORD)Min(size, (U64)(1u<<30));
    DWORD got = 0;
    if(!SetFilePointerEx(file, pos, 0, FILE_BEGIN) || !ReadFile(file, out, chunk, &got, 0) || got == 0) { return 0; }
    out += got;
    offset += got;
    size -= got;
  }
  return 1;
}

internal String8
dp_stream_data(Arena *arena, HANDLE file, U32 block_size, U32 *blocks, U64 block_count, U64 size)
{
  U8 *buf = push_array_no_zero(arena, U8, size + 1);
  U64 done = 0;
  for(U64 idx = 0; idx < block_count && done < size; idx += 1)
  {
    U64 chunk = Min((U64)block_size, size - done);
    if(!dp_read_at(file, (U64)blocks[idx] * block_size, buf + done, chunk)) { return str8_zero(); }
    done += chunk;
  }
  buf[size] = 0;
  return str8(buf, size);
}

// returns the contents of every `*.natvis` named stream in the PDB
internal String8List
dp_embedded_natvis(Arena *arena, String8 pdb_path)
{
  String8List result = {0};
  Temp scratch = scratch_begin(&arena, 1);
  char *cpath = push_array(scratch.arena, char, pdb_path.size + 1);
  MemoryCopy(cpath, pdb_path.str, pdb_path.size);
  HANDLE file = CreateFileA(cpath, GENERIC_READ, FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if(file == INVALID_HANDLE_VALUE) { scratch_end(scratch); return result; }

  U32 header[8] = {0};
  U8 magic[32] = {0};
  if(!dp_read_at(file, 0, magic, sizeof(magic)) || !MemoryMatch(magic, "Microsoft C/C++ MSF 7.00", 24) || !dp_read_at(file, 32, header, sizeof(header)))
  {
    CloseHandle(file);
    scratch_end(scratch);
    return result;
  }
  U32 block_size = header[0];
  U32 dir_bytes = header[3];
  U32 map_block = header[5];
  U64 dir_block_count = block_size != 0 ? (dir_bytes + block_size - 1) / block_size : 0;
  if(dir_block_count == 0 || dir_bytes > (1u<<28))
  {
    CloseHandle(file);
    scratch_end(scratch);
    return result;
  }
  U32 *dir_blocks = push_array(scratch.arena, U32, dir_block_count);
  String8 dir = {0};
  if(dp_read_at(file, (U64)map_block * block_size, dir_blocks, dir_block_count * sizeof(U32)))
  {
    dir = dp_stream_data(scratch.arena, file, block_size, dir_blocks, dir_block_count, dir_bytes);
  }
  U32 stream_count = dir.size >= 4 ? *(U32 *)dir.str : 0;
  if(dir.size >= 4 && (U64)stream_count * 4 + 4 <= dir.size)
  {
    U32 *sizes = (U32 *)(dir.str + 4);
    U32 *block_lists = sizes + stream_count;
    U32 *list_for = push_array(scratch.arena, U32, stream_count + 1);
    U64 total_blocks = 0;
    for(U32 sn = 0; sn < stream_count; sn += 1)
    {
      list_for[sn] = (U32)total_blocks;
      U64 size = sizes[sn] == 0xFFFFFFFFu ? 0 : sizes[sn];
      total_blocks += (size + block_size - 1) / block_size;
    }
    B32 dir_ok = ((U8 *)block_lists - dir.str) + total_blocks * 4 <= dir.size;
    // stream 1 is the PDB info stream, which names the other streams
    if(dir_ok && stream_count > 1 && sizes[1] != 0xFFFFFFFFu)
    {
      String8 info_data = dp_stream_data(scratch.arena, file, block_size, block_lists + list_for[1], (sizes[1] + block_size - 1) / block_size, sizes[1]);
      PDB_Info *info = pdb_info_from_data(scratch.arena, info_data);
      for(PDB_InfoNode *n = info != 0 ? info->first : 0; n != 0; n = n->next)
      {
        B32 is_natvis = n->string.size > 7 && str8_match(str8_skip(n->string, n->string.size - 7), str8_lit(".natvis"), StringMatchFlag_CaseInsensitive);
        if(!is_natvis || n->sn >= stream_count || sizes[n->sn] == 0xFFFFFFFFu) { continue; }
        U64 size = sizes[n->sn];
        String8 data = dp_stream_data(arena, file, block_size, block_lists + list_for[n->sn], (size + block_size - 1) / block_size, size);
        if(data.size != 0) { str8_list_push(arena, &result, data); }
      }
    }
  }
  CloseHandle(file);
  scratch_end(scratch);
  return result;
}

#endif // DAPD_PDB_H
