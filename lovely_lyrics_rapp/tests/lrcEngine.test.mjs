import assert from 'node:assert/strict'
import test from 'node:test'
import { parseMultiTrackLrc } from '../src/lyrics/lrcEngine.ts'

const track = { id: 'test', title: '', artist: '', album: '', durationMs: 30000, source: 'clipboard' }

test('a positive offset advances every timestamp, even when the tag comes last', () => {
  const { lines } = parseMultiTrackLrc(track, '[00:02.00][00:05.50]A\r\n[OFFSET: +250]')
  assert.deepEqual(lines.map(line => line.timeMs), [1750, 5250])
})

test('each track applies its own offset before translation and romaji matching', () => {
  const { lines } = parseMultiTrackLrc(track,
    '[offset:-1000]\n[00:01]A',
    '[00:02]B',
    '[offset:1000]\n[00:03]C',
  )
  assert.deepEqual(lines, [{ timeMs: 2000, orig: 'A', trans: 'B', romaji: 'C' }])
})

test('clamping to zero does not turn a second early line into a translation', () => {
  const { lines } = parseMultiTrackLrc(track, '[offset:1500]\n[00:00]A\n[00:01]B')
  assert.deepEqual(lines.map(line => [line.timeMs, line.orig, line.trans]), [[0, 'A', ''], [0, 'B', '']])
})

test('invalid offsets leave timestamps alone; a metadata tag is not plain text', () => {
  assert.equal(parseMultiTrackLrc(track, '[offset:1s]\n[00:01]A').lines[0].timeMs, 1000)
  assert.deepEqual(parseMultiTrackLrc(track, '[offset:250]\nA').lines.map(line => line.orig), ['A'])
})
