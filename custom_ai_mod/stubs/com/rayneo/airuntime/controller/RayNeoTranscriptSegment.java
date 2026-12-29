package com.rayneo.airuntime.controller;

public final class RayNeoTranscriptSegment {
    private final long segSeq;
    private final long startMs;
    private final long endMs;
    private final int speakerRole;
    private final String speakerLabel;
    private final boolean unclear;

    public RayNeoTranscriptSegment() {
        this(0L, 0L, 0L, 0, "", false);
    }

    public RayNeoTranscriptSegment(
            long segSeq,
            long startMs,
            long endMs,
            int speakerRole,
            String speakerLabel,
            boolean unclear
    ) {
        this.segSeq = segSeq;
        this.startMs = startMs;
        this.endMs = endMs;
        this.speakerRole = speakerRole;
        this.speakerLabel = speakerLabel == null ? "" : speakerLabel;
        this.unclear = unclear;
    }

    public final long getSegSeq() { return segSeq; }
    public final long getStartMs() { return startMs; }
    public final long getEndMs() { return endMs; }
    public final int getSpeakerRole() { return speakerRole; }
    public final String getSpeakerLabel() { return speakerLabel; }
    public final boolean getUnclear() { return unclear; }
}
