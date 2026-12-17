import { describe, expect, it, vi } from 'vitest';
import type { Tool } from '@modelcontextprotocol/client';
import {
  attachMcpParamHeaders,
  buildToolParamHeaders,
  encodeMcpParamValue,
  scanXMcpHeaderDeclarations,
  withMcpParamHeaders
} from '../src/upstream/param-headers.js';

describe('encodeMcpParamValue', () => {
  it('passes plain printable ASCII values through unchanged', () => {
    expect(encodeMcpParamValue('k3v53')).toBe('k3v53');
    expect(encodeMcpParamValue('mcp-hub')).toBe('mcp-hub');
    expect(encodeMcpParamValue('hello world')).toBe('hello world');
  });

  it('base64-encodes empty strings, whitespace-padded values, non-ASCII, and sentinel lookalikes', () => {
    expect(encodeMcpParamValue('')).toBe('=?base64??=');
    expect(encodeMcpParamValue(' padded')).toBe(`=?base64?${Buffer.from(' padded', 'utf8').toString('base64')}?=`);
    expect(encodeMcpParamValue('padded ')).toBe(`=?base64?${Buffer.from('padded ', 'utf8').toString('base64')}?=`);
    expect(encodeMcpParamValue('café')).toBe(`=?base64?${Buffer.from('café', 'utf8').toString('base64')}?=`);
    expect(encodeMcpParamValue('line1\nline2')).toBe(`=?base64?${Buffer.from('line1\nline2', 'utf8').toString('base64')}?=`);
    expect(encodeMcpParamValue('=?base64?YWJj?=')).toBe(`=?base64?${Buffer.from('=?base64?YWJj?=', 'utf8').toString('base64')}?=`);
  });
});

describe('scanXMcpHeaderDeclarations', () => {
  it('collects valid top-level and nested property declarations', () => {
    const schema = {
      type: 'object',
      properties: {
        owner: { type: 'string', 'x-mcp-header': 'owner' },
        perPage: { type: 'integer', 'x-mcp-header': 'per-page' },
        draft: { type: 'boolean', 'x-mcp-header': 'is_draft' },
        nested: {
          type: 'object',
          properties: {
            repo: { type: 'string', 'x-mcp-header': 'repo' }
          }
        }
      }
    };
    expect(scanXMcpHeaderDeclarations(schema)).toEqual([
      { path: ['owner'], headerName: 'owner', type: 'string' },
      { path: ['perPage'], headerName: 'per-page', type: 'integer' },
      { path: ['draft'], headerName: 'is_draft', type: 'boolean' },
      { path: ['nested', 'repo'], headerName: 'repo', type: 'string' }
    ]);
  });

  it('rejects schemas with invalid x-mcp-header annotations', () => {
    // Non-permitted type: number
    expect(
      scanXMcpHeaderDeclarations({
        type: 'object',
        properties: { ratio: { type: 'number', 'x-mcp-header': 'ratio' } }
      })
    ).toEqual([]);

    // Non-reachable under items
    expect(
      scanXMcpHeaderDeclarations({
        type: 'object',
        properties: {
          list: {
            type: 'array',
            items: { type: 'string', 'x-mcp-header': 'item' }
          }
        }
      })
    ).toEqual([]);

    // Invalid RFC 9110 token
    expect(
      scanXMcpHeaderDeclarations({
        type: 'object',
        properties: { owner: { type: 'string', 'x-mcp-header': 'bad header' } }
      })
    ).toEqual([]);

    // Case-insensitive duplicate
    expect(
      scanXMcpHeaderDeclarations({
        type: 'object',
        properties: {
          a: { type: 'string', 'x-mcp-header': 'Owner' },
          b: { type: 'string', 'x-mcp-header': 'owner' }
        }
      })
    ).toEqual([]);
  });
});

describe('buildToolParamHeaders', () => {
  const tool = {
    name: 'list_branches',
    inputSchema: {
      type: 'object',
      properties: {
        owner: { type: 'string', 'x-mcp-header': 'owner' },
        repo: { type: 'string', 'x-mcp-header': 'repo' },
        perPage: { type: 'integer', 'x-mcp-header': 'per-page' },
        protectedOnly: { type: 'boolean', 'x-mcp-header': 'protected' }
      }
    }
  } as Tool;

  it('projects present primitive arguments and omits null/undefined/mismatched values', () => {
    expect(
      buildToolParamHeaders(tool, {
        owner: 'k3v53',
        repo: 'mcp-hub',
        perPage: 30,
        protectedOnly: false
      })
    ).toEqual({
      'Mcp-Param-owner': 'k3v53',
      'Mcp-Param-repo': 'mcp-hub',
      'Mcp-Param-per-page': '30',
      'Mcp-Param-protected': 'false'
    });

    expect(
      buildToolParamHeaders(tool, {
        owner: 'café',
        repo: null,
        perPage: 1.5,
        protectedOnly: 'yes'
      })
    ).toEqual({
      'Mcp-Param-owner': `=?base64?${Buffer.from('café', 'utf8').toString('base64')}?=`
    });
  });
});

describe('attachMcpParamHeaders & withMcpParamHeaders', () => {
  const tools = [
    {
      name: 'list_branches',
      inputSchema: {
        type: 'object',
        properties: {
          owner: { type: 'string', 'x-mcp-header': 'owner' },
          repo: { type: 'string', 'x-mcp-header': 'repo' }
        }
      }
    }
  ] as Tool[];

  it('attaches Mcp-Param-* headers on POST tools/call without overwriting existing headers', () => {
    const headers = new Headers({ 'Mcp-Param-owner': 'preset-owner' });
    const body = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'list_branches', arguments: { owner: 'k3v53', repo: 'mcp-hub' } }
    });
    attachMcpParamHeaders(headers, body, tools);
    expect(headers.get('Mcp-Param-owner')).toBe('preset-owner');
    expect(headers.get('Mcp-Param-repo')).toBe('mcp-hub');
  });

  it('ignores non-tools/call bodies and non-POST requests in withMcpParamHeaders', async () => {
    const inner = vi.fn<typeof fetch>(async () => new Response('ok'));
    const wrapped = withMcpParamHeaders(inner, () => tools);

    await wrapped('https://example.com/mcp', { method: 'GET' });
    expect(new Headers(inner.mock.calls[0]![1]?.headers).get('Mcp-Param-owner')).toBeNull();

    await wrapped('https://example.com/mcp', {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })
    });
    expect(new Headers(inner.mock.calls[1]![1]?.headers).get('Mcp-Param-owner')).toBeNull();

    await wrapped('https://example.com/mcp', {
      method: 'POST',
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'list_branches', arguments: { owner: 'k3v53', repo: 'mcp-hub' } }
      })
    });
    const sent = new Headers(inner.mock.calls[2]![1]?.headers);
    expect(sent.get('Mcp-Param-owner')).toBe('k3v53');
    expect(sent.get('Mcp-Param-repo')).toBe('mcp-hub');
  });
});
