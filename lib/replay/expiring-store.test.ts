import { describe, expect, it } from 'vitest';

import { errorCode } from '../../test/helpers/errors';
import { ReplayError } from './errors';
import { ExpiringStore } from './expiring-store';

/** A store holding `entries` ([key, until]) with value = key. */
function storeWith(capacity: number, entries: [string, number][]): ExpiringStore<string> {
  const store = new ExpiringStore<string>(capacity);
  for (const [key, until] of entries) store.set(key, key, until);
  return store;
}

describe('ExpiringStore capacity', () => {
  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53])(
    'refuses capacity %s',
    (capacity) => {
      expect(errorCode(() => new ExpiringStore(capacity), ReplayError)).toBe('replay.capacity');
    },
  );

  it('keeps the capacity it was built with', () => {
    expect(new ExpiringStore(3).capacity).toBe(3);
  });
});

describe('ExpiringStore expiry', () => {
  it('returns a value until its end, then forgets it', () => {
    const store = storeWith(3, [['a', 100]]);
    expect(store.get('a', 99)).toBe('a');
    expect(store.size).toBe(1);
    expect(store.get('a', 100)).toBeUndefined();
    expect(store.size).toBe(0);
    expect(store.get('a', 50)).toBeUndefined();
  });

  it('keeps every entry live when the clock is not a number', () => {
    const store = storeWith(3, [['a', 100]]);
    expect(store.get('a', Number.NaN)).toBe('a');
  });

  it('returns nothing for an unknown key', () => {
    expect(storeWith(3, []).get('a', 0)).toBeUndefined();
  });

  it('replaces the value and end of an existing key without growing', () => {
    const store = storeWith(1, [['a', 100]]);
    store.set('a', 'b', 200);
    expect(store.size).toBe(1);
    expect(store.get('a', 150)).toBe('b');
  });

  it('deletes a key', () => {
    const store = storeWith(3, [['a', 100]]);
    store.delete('a');
    expect(store.get('a', 0)).toBeUndefined();
    expect(store.size).toBe(0);
  });

  it('counts expired entries until a lookup or a sweep removes them', () => {
    const store = storeWith(3, [
      ['a', 10],
      ['b', 20],
    ]);
    expect(store.hasRoom(50)).toBe(true);
    expect(store.size).toBe(2);
    expect(store.sweeps).toBe(0);
  });
});

describe('ExpiringStore room', () => {
  it('has room below capacity', () => {
    expect(storeWith(2, [['a', 100]]).hasRoom(0)).toBe(true);
  });

  it('refuses to add a key when full and never evicts a live entry', () => {
    const store = storeWith(2, [
      ['a', 100],
      ['b', 100],
    ]);
    expect(
      errorCode(() => {
        store.set('c', 'c', 100);
      }, ReplayError),
    ).toBe('replay.full');
    expect(store.size).toBe(2);
    expect(store.get('a', 0)).toBe('a');
    expect(store.get('b', 0)).toBe('b');
    expect(store.get('c', 0)).toBeUndefined();
  });

  it('reports a full store of live entries without scanning it', () => {
    const store = storeWith(2, [
      ['a', 100],
      ['b', 200],
    ]);
    expect(store.hasRoom(99)).toBe(false);
    expect(store.sweeps).toBe(0);
  });

  it('sweeps once the earliest entry can expire, freeing exactly the expired ones', () => {
    const store = storeWith(3, [
      ['a', 100],
      ['b', 101],
      ['c', 100],
    ]);
    expect(store.hasRoom(100)).toBe(true);
    expect(store.sweeps).toBe(1);
    expect(store.size).toBe(1);
    expect(store.get('b', 100)).toBe('b');
  });

  it('does not rescan until the next earliest end is reached', () => {
    const store = storeWith(2, [
      ['a', 10],
      ['b', 20],
    ]);
    expect(store.hasRoom(10)).toBe(true);
    store.set('c', 'c', 30);
    expect(store.hasRoom(15)).toBe(false);
    expect(store.hasRoom(19)).toBe(false);
    expect(store.sweeps).toBe(1);
    expect(store.hasRoom(20)).toBe(true);
    expect(store.sweeps).toBe(2);
    expect(store.get('c', 20)).toBe('c');
  });

  it('lowers the next scan time when an entry with an earlier end is added', () => {
    const store = storeWith(2, [
      ['a', 100],
      ['b', 100],
    ]);
    store.delete('b');
    store.set('c', 'c', 30);
    expect(store.hasRoom(29)).toBe(false);
    expect(store.sweeps).toBe(0);
    expect(store.hasRoom(30)).toBe(true);
    expect(store.sweeps).toBe(1);
  });

  it('stays full without scanning when the clock is not a number', () => {
    const store = storeWith(1, [['a', 10]]);
    expect(store.hasRoom(Number.NaN)).toBe(false);
    expect(store.sweeps).toBe(0);
  });

  it('has room again after a sweep empties it', () => {
    const store = storeWith(1, [['a', 10]]);
    expect(store.hasRoom(10)).toBe(true);
    store.set('b', 'b', 40);
    expect(store.hasRoom(39)).toBe(false);
    expect(store.hasRoom(40)).toBe(true);
    expect(store.sweeps).toBe(2);
  });
});
