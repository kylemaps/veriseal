# ROS 2 with the MCAP recorder plugin, and veriseal's dependencies in a virtual environment on the
# system Python (3.10 on Humble, 3.12 on Jazzy).
# Mount the repository at /src; veriseal runs from there without being installed.
#   docker build -t veriseal-ros2-humble bench/ros2_replay
#   docker build --build-arg ROS_DISTRO=jazzy -t veriseal-ros2-jazzy bench/ros2_replay
ARG ROS_DISTRO=humble
FROM ros:${ROS_DISTRO}-ros-base
ARG ROS_DISTRO
RUN apt-get update && apt-get install -y --no-install-recommends \
        ros-${ROS_DISTRO}-rosbag2-storage-mcap ros-${ROS_DISTRO}-control-msgs \
        python3-venv procps \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/vs && /opt/vs/bin/pip install --upgrade pip && \
    /opt/vs/bin/pip install "mcap>=1.1.1,<2" cryptography rosbags zstandard lz4
ENV PYTHONPATH=/src/src
