use super::{
    flush_obj, pick_tier, rows, BurstQuery, Col, Event, EventsQuery, FlushMode, Segment, Series, SeriesQuery, Store,
    StoreError,
};

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub fn query_series(
        &mut self,
        id: u64,
        fields: &[String],
        from: u32,
        to: u32,
        points: u32,
        tier: Option<usize>,
        now: u32,
    ) -> Result<Series, StoreError> {
        self.plan_series(id, fields, from, to, points, tier, now)?.run()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn plan_series(
        &mut self,
        id: u64,
        fields: &[String],
        from: u32,
        to: u32,
        points: u32,
        tier: Option<usize>,
        now: u32,
    ) -> Result<SeriesQuery, StoreError> {
        let meta = self.reg.get(id).ok_or(StoreError::NotFound)?;
        let nf = meta.schema.fields.len();
        let interval = meta.interval;
        let mut idx: Vec<usize> = Vec::new();
        if fields.is_empty() {
            idx.extend(0..nf);
        } else {
            for f in fields {
                match meta.schema.field_index(f) {
                    Some(i) => idx.push(i),
                    None => return Err(StoreError::Invalid(format!("no such field: {}", f))),
                }
            }
        }
        let cols: Vec<Col> = idx
            .iter()
            .map(|i| {
                let f = &meta.schema.fields[*i];
                Col {
                    name: f.name.clone(),
                    kind: f.kind,
                    unit: f.unit.clone(),
                    v: Vec::new(),
                    min: Vec::new(),
                    max: Vec::new(),
                    count: Vec::new(),
                    tmax: Vec::new(),
                    mask: Vec::new(),
                }
            })
            .collect();

        let pol = &self.policies[self.policy_of(&meta.key)];
        let raw_seg = pol.raw_seg;
        let aggs = pol.aggs_for(interval);
        let obj_tiers: Vec<usize> = aggs.iter().map(|a| a.0).collect();
        let mut tier_list: Vec<(u32, u64)> = vec![(interval, pol.raw_span as u64)];
        for a in &aggs {
            tier_list.push((a.1, a.2));
        }
        let tier = match tier {
            Some(t) if t < tier_list.len() => t,
            Some(_) => return Err(StoreError::Invalid("no such tier".into())),
            None => pick_tier(&tier_list, from, to, points, now),
        };
        let step = tier_list[tier].0;

        if let Some(o) = self.live.get_mut(&id) {
            if let Err(e) = flush_obj(&mut self.seg, id, o, FlushMode::Normal, now) {
                self.stats.io_errors += 1;
                return Err(StoreError::Io(e));
            }
        }
        let (plan, open) = if tier == 0 {
            (self.seg.plan_read(raw_seg, id, Some(rows::raw_size(nf)), from, to)?, None)
        } else {
            let k = tier - 1;
            let lo = from - from % step;
            let plan = self.seg.plan_read(obj_tiers[k], id, Some(rows::agg_size(nf)), lo, to)?;
            let open = self
                .live
                .get(&id)
                .and_then(|o| o.accs.get(k))
                .filter(|acc| acc.has_data() && acc.t >= lo && acc.t <= to)
                .map(|acc| acc.to_row());
            (plan, open)
        };
        Ok(SeriesQuery { tier, step, nf, idx, cols, plan, open })
    }

    pub fn query_bursts(&self, id: u64, from: u32, to: u32) -> Result<Vec<Segment>, StoreError> {
        self.plan_bursts(id, from, to)?.run()
    }

    pub fn plan_bursts(&self, id: u64, from: u32, to: u32) -> Result<BurstQuery, StoreError> {
        if self.reg.get(id).is_none() {
            return Err(StoreError::NotFound);
        }
        Ok(BurstQuery { path: self.obj_path(id, "burst"), from, to })
    }

    pub fn query_events(&mut self, from_ms: i64, to_ms: i64, obj: Option<u64>, limit: usize) -> Result<Vec<Event>, StoreError> {
        self.plan_events(from_ms, to_ms, obj, limit)?.run()
    }

    pub fn plan_events(&mut self, from_ms: i64, to_ms: i64, obj: Option<u64>, limit: usize) -> Result<EventsQuery, StoreError> {
        Ok(EventsQuery(self.events.plan_query(from_ms, to_ms, obj, limit)?))
    }
}
