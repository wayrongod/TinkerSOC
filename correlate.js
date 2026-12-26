'use strict';

// One successful login closes the current sequence for this host, account and IP.
function correlate(rows) {
  if (!Array.isArray(rows) || rows.length > 20000)
    throw Error('Ожидаю массив до 20 000 событий');
  const events = rows.map((row,i) => {
    if (!row || !['host','user','ip','time'].every(k =>
        typeof row[k] === 'string' && row[k].trim() && row[k].length <= 128) ||
        !['failed','accepted'].includes(row.result) ||
        !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(row.time) ||
        !Number.isFinite(Date.parse(row.time)) ||
        new Date(row.time).toISOString() !== row.time.replace('Z','.000Z'))
      throw Error('Проверь поля события №' + (i+1));
    const {host,user,ip,time,result} = row;
    return {host,user,ip,time,result,ms:Date.parse(time)};
  }).sort((a,b) => a.ms-b.ms);

  const pending = new Map(), alerts = [];
  for (const event of events) {
    const key = JSON.stringify([event.host,event.user,event.ip]);
    if (event.result === 'failed') {
      if (!pending.has(key)) pending.set(key,[]);
      pending.get(key).push(event);
    } else {
      const failures = (pending.get(key) || []).filter(f => event.ms-f.ms <= 120000);
      if (failures.length >= 5) alerts.push({...event, failures});
      pending.delete(key);
    }
  }
  return {events, alerts:alerts.reverse()};
}

if (typeof module !== 'undefined') module.exports = correlate;
